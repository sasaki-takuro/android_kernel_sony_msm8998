/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pressure stall information for CPU, memory and IO
 *
 * Copyright (c) 2018 Facebook, Inc.
 * Author: Johannes Weiner <hannes@cmpxchg.org>
 *
 * Backported from upstream Linux (4.20 / 5.2+) for msm8998 4.4 kernel.
 */

#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>
#include <linux/seqlock.h>
#include <linux/uaccess.h>
#include <linux/cgroup.h>
#include <linux/module.h>
#include <linux/ctype.h>
#include <linux/file.h>
#include <linux/poll.h>
#include <linux/psi.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/ktime.h>

#include "sched.h"

static int psi_bug __read_mostly;

DEFINE_STATIC_KEY_FALSE(psi_disabled);

#ifdef CONFIG_PSI_DEFAULT_DISABLED
static bool psi_enable;
#else
static bool psi_enable = true;
#endif
static int __init setup_psi(char *str)
{
	return kstrtobool(str, &psi_enable) == 0;
}
__setup("psi=", setup_psi);

/* Running averages - we rely on being higher freq than 2s */
#define PSI_FREQ	(2*HZ+1)	/* 2 sec intervals */
#define EXP_10s		1677		/* 1/exp(2s/10s) as fixed-point */
#define EXP_60s		1981		/* 1/exp(2s/60s) */
#define EXP_300s	2034		/* 1/exp(2s/300s) */

#define LOAD_INT(x) ((x) >> FSHIFT)
#define LOAD_FRAC(x) LOAD_INT(((x) & (FIXED_1-1)) * 100)

static unsigned long
psi_fixed_power_int(unsigned long x, unsigned int frac_bits, unsigned int n)
{
	unsigned long result = 1UL << frac_bits;

	if (n) {
		for (;;) {
			if (n & 1) {
				result *= x;
				result += 1UL << (frac_bits - 1);
				result >>= frac_bits;
			}
			n >>= 1;
			if (!n)
				break;
			x *= x;
			x += 1UL << (frac_bits - 1);
			x >>= frac_bits;
		}
	}

	return result;
}

static unsigned long
calc_load(unsigned long load, unsigned long exp, unsigned long active)
{
	unsigned long newload;

	newload = load * exp + active * (FIXED_1 - exp);
	if (active >= load)
		newload += FIXED_1 - 1;

	return newload / FIXED_1;
}

static unsigned long
calc_load_n(unsigned long load, unsigned long exp,
	    unsigned long active, unsigned int n)
{
	return calc_load(load, psi_fixed_power_int(exp, FSHIFT, n), active);
}

/* Sampling frequency in nanoseconds */
static u64 psi_period __read_mostly;

/* System-level pressure and stall tracking */
static DEFINE_PER_CPU(struct psi_group_cpu, system_group_pcpu);
struct psi_group psi_system = {
	.pcpu = &system_group_pcpu,
};

static void psi_avgs_work(struct work_struct *work);

static void poll_timer_fn(unsigned long data);

static void group_init(struct psi_group *group)
{
	int cpu;

	for_each_possible_cpu(cpu)
		seqcount_init(&per_cpu_ptr(group->pcpu, cpu)->seq);
	mutex_init(&group->avgs_lock);
	group->avg_last_update = sched_clock();
	group->avg_next_update = group->avg_last_update + psi_period;
	INIT_DELAYED_WORK(&group->avgs_work, psi_avgs_work);
	mutex_init(&group->trigger_lock);
	for (cpu = 0; cpu < NR_PSI_STATES - 1; cpu++)
		INIT_LIST_HEAD(&group->triggers[cpu]);
	group->polling_next_update = ULLONG_MAX;
	setup_timer(&group->poll_timer, poll_timer_fn, (unsigned long)group);
	init_waitqueue_head(&group->poll_wait);
}

void __init psi_init(void)
{
	if (!psi_enable) {
		static_branch_enable(&psi_disabled);
		return;
	}

	psi_period = jiffies_to_nsecs(PSI_FREQ);
	group_init(&psi_system);
}

static bool test_state(unsigned int *tasks, enum psi_states state)
{
	switch (state) {
	case PSI_IO_SOME:
		return unlikely(tasks[NR_IOWAIT]);
	case PSI_IO_FULL:
		return unlikely(tasks[NR_IOWAIT] && !tasks[NR_RUNNING]);
	case PSI_MEM_SOME:
		return unlikely(tasks[NR_MEMSTALL]);
	case PSI_MEM_FULL:
		return unlikely(tasks[NR_MEMSTALL] &&
			tasks[NR_RUNNING] == tasks[NR_MEMSTALL_RUNNING]);
	case PSI_CPU_SOME:
		return unlikely(tasks[NR_RUNNING] > tasks[NR_ONCPU]);
	case PSI_CPU_FULL:
		return unlikely(tasks[NR_RUNNING] && !tasks[NR_ONCPU]);
	case PSI_NONIDLE:
		return tasks[NR_IOWAIT] || tasks[NR_MEMSTALL] ||
			tasks[NR_RUNNING];
	default:
		return false;
	}
}

static void get_recent_times(struct psi_group *group, int cpu,
			     enum psi_aggregators aggregator, u32 *times,
			     u32 *pchanged_states)
{
	struct psi_group_cpu *groupc = per_cpu_ptr(group->pcpu, cpu);
	u64 now, state_start;
	enum psi_states s;
	unsigned int seq;
	u32 state_mask;

	*pchanged_states = 0;

	/* Snapshot a coherent view of the CPU state */
	do {
		seq = read_seqcount_begin(&groupc->seq);
		now = cpu_clock(cpu);
		memcpy(times, groupc->times, sizeof(groupc->times));
		state_mask = groupc->state_mask;
		state_start = groupc->state_start;
	} while (read_seqcount_retry(&groupc->seq, seq));

	/* Calculate state time deltas against the previous snapshot */
	for (s = 0; s < NR_PSI_STATES; s++) {
		u32 delta;

		if (state_mask & (1 << s))
			times[s] += now - state_start;

		delta = times[s] - groupc->times_prev[aggregator][s];
		groupc->times_prev[aggregator][s] = times[s];

		times[s] = delta;
		if (delta)
			*pchanged_states |= (1 << s);
	}
}

static void calc_avgs(unsigned long avg[3], int missed_periods,
		      u64 time, u64 period)
{
	unsigned long pct;

	/* Fill in zeroes for periods of no activity */
	if (missed_periods) {
		avg[0] = calc_load_n(avg[0], EXP_10s, 0, missed_periods);
		avg[1] = calc_load_n(avg[1], EXP_60s, 0, missed_periods);
		avg[2] = calc_load_n(avg[2], EXP_300s, 0, missed_periods);
	}

	/* Sample the most recent active period */
	pct = div_u64(time * 100, period);
	pct *= FIXED_1;
	avg[0] = calc_load(avg[0], EXP_10s, pct);
	avg[1] = calc_load(avg[1], EXP_60s, pct);
	avg[2] = calc_load(avg[2], EXP_300s, pct);
}

static void collect_percpu_times(struct psi_group *group,
				 enum psi_aggregators aggregator,
				 u32 *pchanged_states)
{
	u64 deltas[NR_PSI_STATES - 1] = { 0, };
	unsigned long nonidle_total = 0;
	u32 changed_states = 0;
	int cpu;
	int s;

	for_each_possible_cpu(cpu) {
		u32 times[NR_PSI_STATES];
		u32 nonidle;
		u32 cpu_changed_states;

		get_recent_times(group, cpu, aggregator, times,
				&cpu_changed_states);
		changed_states |= cpu_changed_states;

		nonidle = nsecs_to_jiffies(times[PSI_NONIDLE]);
		nonidle_total += nonidle;

		for (s = 0; s < PSI_NONIDLE; s++)
			deltas[s] += (u64)times[s] * nonidle;
	}

	if (nonidle_total) {
		for (s = 0; s < PSI_NONIDLE; s++)
			group->total[aggregator][s] +=
					div_u64(deltas[s], nonidle_total);
	}

	if (pchanged_states)
		*pchanged_states = changed_states;
}

static u64 update_averages(struct psi_group *group, u64 now)
{
	unsigned long missed_periods = 0;
	u64 expires, period;
	u64 avg_expected;
	int s;

	expires = group->avg_next_update;
	if (now - expires >= psi_period)
		missed_periods = div_u64(now - expires, psi_period);

	avg_expected = expires + missed_periods * psi_period;
	period = now - (group->avg_last_update + missed_periods * psi_period);
	group->avg_last_update = now;

	for (s = 0; s < NR_PSI_STATES - 1; s++) {
		u32 sample;

		sample = group->total[PSI_AVGS][s] - group->avg_total[s];
		if (sample > period)
			sample = period;
		group->avg_total[s] = group->total[PSI_AVGS][s];
		calc_avgs(group->avg[s], missed_periods, sample, period);
	}

	return avg_expected + psi_period;
}

static void psi_avgs_work(struct work_struct *work)
{
	struct delayed_work *dwork;
	struct psi_group *group;
	u32 changed_states;
	bool nonidle;
	u64 now;

	dwork = to_delayed_work(work);
	group = container_of(dwork, struct psi_group, avgs_work);

	mutex_lock(&group->avgs_lock);

	now = sched_clock();

	collect_percpu_times(group, PSI_AVGS, &changed_states);
	nonidle = changed_states & (1 << PSI_NONIDLE);

	if (now >= group->avg_next_update)
		group->avg_next_update = update_averages(group, now);

	mutex_unlock(&group->avgs_lock);

	if (nonidle) {
		schedule_delayed_work(dwork, nsecs_to_jiffies(
				group->avg_next_update - now) + 1);
	}
}

static u64 window_update(struct psi_trigger *t, u64 now, u64 total,
			 u64 prev_total)
{
	u64 elapsed;
	u64 growth;

	elapsed = now - t->win_start;
	growth = total - t->win_time;

	if (elapsed >= t->win_size) {
		if (elapsed >= 2 * t->win_size) {
			u64 base = max(t->win_time, prev_total);

			growth = total > base ? total - base : 0;
		}
		t->win_start = now;
		t->win_time = total;
		return growth;
	}

	return growth;
}

static u64 update_triggers(struct psi_group *group, u64 now)
{
	struct psi_trigger *t;
	bool new_stall = false;
	u64 *total = group->total[PSI_POLL];
	int s;

	for (s = 0; s < NR_PSI_STATES - 1; s++) {
		u64 prev_total;

		if (!group->nr_triggers[s])
			continue;

		prev_total = group->polling_total[s];
		if (total[s] == prev_total) {
			list_for_each_entry(t, &group->triggers[s], node) {
				if (now - t->win_start >= t->win_size) {
					t->win_start = now;
					t->win_time = total[s];
				}
			}
			continue;
		}
		new_stall = true;

		list_for_each_entry(t, &group->triggers[s], node) {
			u64 growth;

			growth = window_update(t, now, total[s], prev_total);
			if (growth < t->threshold)
				continue;

			if (now < t->last_event_time + t->win_size)
				continue;

			t->last_event_time = now;
			t->win_start = now;
			t->win_time = total[s];
			t->pending_event = true;
		}
	}

	if (new_stall)
		memcpy(group->polling_total, total,
				sizeof(group->polling_total));

	return now + group->poll_min_period;
}

static void psi_poll_work(struct psi_group *group)
{
	u32 changed_states;
	u64 now;

	mutex_lock(&group->trigger_lock);

	if (!group->poll_states || !group->poll_min_period) {
		group->polling_next_update = ULLONG_MAX;
		atomic_set(&group->poll_scheduled, 0);
		goto out;
	}

	now = sched_clock();

	collect_percpu_times(group, PSI_POLL, &changed_states);

	if (changed_states & group->poll_states) {
		group->polling_until = now +
			group->poll_min_period * 10;
	}

	if (now > group->polling_until) {
		u32 active_states = 0;
		int cpu;

		group->polling_next_update = ULLONG_MAX;
		atomic_set(&group->poll_scheduled, 0);
		/* Pair with atomic_xchg() in psi_group_change(). */
		smp_mb();

		collect_percpu_times(group, PSI_POLL, &changed_states);
		for_each_possible_cpu(cpu)
			active_states |= READ_ONCE(
				per_cpu_ptr(group->pcpu, cpu)->state_mask);

		if (((changed_states | active_states) & group->poll_states) &&
		    !atomic_xchg(&group->poll_scheduled, 1)) {
			now = sched_clock();
			group->polling_until = now +
				group->poll_min_period * 10;
		} else {
			goto out;
		}
	}

	if (group->polling_next_update == ULLONG_MAX ||
	    now >= group->polling_next_update)
		group->polling_next_update = update_triggers(group, now);

	{
		int s;
		struct psi_trigger *t;

		for (s = 0; s < NR_PSI_STATES - 1; s++) {
			list_for_each_entry(t, &group->triggers[s], node) {
				if (t->pending_event) {
					t->pending_event = false;
					cmpxchg(&t->event, 0, 1);
					wake_up_interruptible(&t->event_wait);
				}
			}
		}
	}

	if (group->polling_next_update > now)
		mod_timer(&group->poll_timer, jiffies + nsecs_to_jiffies(
				group->polling_next_update - now) + 1);
	else
		mod_timer(&group->poll_timer, jiffies + 1);

out:
	mutex_unlock(&group->trigger_lock);
}

static int psi_poll_worker(void *data)
{
	struct psi_group *group = data;

	sched_setscheduler(current, SCHED_FIFO, &(struct sched_param){ .sched_priority = 1 });

	while (true) {
		wait_event_interruptible(group->poll_wait,
				atomic_cmpxchg(&group->poll_wakeup, 1, 0) ||
				kthread_should_stop());
		if (kthread_should_stop())
			break;

		psi_poll_work(group);
	}
	return 0;
}

static void poll_timer_fn(unsigned long data)
{
	struct psi_group *group = (struct psi_group *)data;

	atomic_set(&group->poll_wakeup, 1);
	wake_up_interruptible(&group->poll_wait);
}

static void record_times(struct psi_group_cpu *groupc, int cpu,
			 bool memstall_tick)
{
	u32 delta;
	u64 now;
	int s;

	now = cpu_clock(cpu);
	delta = now - groupc->state_start;
	groupc->state_start = now;

	for (s = 0; s < NR_PSI_STATES; s++) {
		if (groupc->state_mask & (1 << s))
			groupc->times[s] += delta;
	}
}

static void psi_group_change(struct psi_group *group, int cpu,
			     unsigned int clear, unsigned int set,
			     bool wake_clock)
{
	struct psi_group_cpu *groupc;
	u32 state_mask = 0;
	unsigned int t, m;
	enum psi_states s;

	groupc = per_cpu_ptr(group->pcpu, cpu);

	write_seqcount_begin(&groupc->seq);

	record_times(groupc, cpu, false);

	for (t = 0, m = clear; m; m &= ~(1 << t), t++) {
		if (!(m & (1 << t)))
			continue;
		if (groupc->tasks[t]) {
			groupc->tasks[t]--;
		} else if (!psi_bug) {
			printk_deferred(KERN_ERR "psi: task underflow! cpu=%d t=%d tasks=[%u %u %u %u %u] clear=%x set=%x\n",
					cpu, t, groupc->tasks[0],
					groupc->tasks[1], groupc->tasks[2],
					groupc->tasks[3], groupc->tasks[4],
					clear, set);
			psi_bug = 1;
		}
	}

	for (t = 0; set; set &= ~(1 << t), t++)
		if (set & (1 << t))
			groupc->tasks[t]++;

	for (s = 0; s < NR_PSI_STATES; s++) {
		if (test_state(groupc->tasks, s))
			state_mask |= (1 << s);
	}
	groupc->state_mask = state_mask;

	write_seqcount_end(&groupc->seq);

	if (state_mask & READ_ONCE(group->poll_states)) {
		unsigned long flags;

		if (wake_clock && !atomic_xchg(&group->poll_scheduled, 1)) {
			local_irq_save(flags);
			mod_timer(&group->poll_timer, jiffies + 1);
			local_irq_restore(flags);
		}
	}

	if (wake_clock && likely(system_wq) && !delayed_work_pending(&group->avgs_work))
		schedule_delayed_work(&group->avgs_work, PSI_FREQ);
}

static struct psi_group *iterate_groups(struct task_struct *task, void **iter)
{
#ifdef CONFIG_CGROUPS
	struct cgroup *cgrp = NULL;

	if (!*iter)
		cgrp = task_dfl_cgroup(task);
	else if (*iter == &psi_system)
		return NULL;
	else
		cgrp = cgroup_parent((struct cgroup *)*iter);

	if (cgrp && cgroup_parent(cgrp)) {
		*iter = cgrp;
		return &cgrp->psi;
	}
#else
	if (*iter)
		return NULL;
#endif
	*iter = &psi_system;
	return &psi_system;
}

void psi_enqueue(struct task_struct *p, bool wakeup)
{
	int clear = 0, set = TSK_RUNNING;

	if (static_branch_likely(&psi_disabled))
		return;

	if (!p->pid)
		return;

	if (wakeup) {
		if (p->psi_flags & TSK_IOWAIT)
			clear |= TSK_IOWAIT;
		if (unlikely(p->psi_memstall_migrated)) {
			p->psi_memstall_migrated = 0;
			set |= TSK_MEMSTALL | TSK_MEMSTALL_RUNNING;
		} else if (p->psi_flags & TSK_MEMSTALL) {
			set |= TSK_MEMSTALL_RUNNING;
		}
	} else if (p->psi_flags & TSK_MEMSTALL) {
		struct psi_group *group;
		void *iter = NULL;
		int cpu = task_cpu(p);

		set |= TSK_MEMSTALL_RUNNING;
		while ((group = iterate_groups(p, &iter)))
			psi_group_change(group, cpu, 0, TSK_MEMSTALL, true);
	}

	psi_task_change(p, clear, set);
}

void psi_dequeue(struct task_struct *p, bool sleep)
{
	int clear = TSK_RUNNING;

	if (static_branch_likely(&psi_disabled))
		return;

	if (!p->pid)
		return;

	/*
	 * When a task sleeps, psi_task_switch() clears TSK_RUNNING and sets
	 * TSK_IOWAIT atomically with clearing TSK_ONCPU.
	 */
	if (sleep)
		return;

	if (p->psi_flags & TSK_MEMSTALL)
		clear |= TSK_MEMSTALL_RUNNING;

	psi_task_change(p, clear, 0);

	if (p->psi_flags & TSK_MEMSTALL) {
		struct psi_group *group;
		void *iter = NULL;
		int cpu = task_cpu(p);

		while ((group = iterate_groups(p, &iter)))
			psi_group_change(group, cpu, TSK_MEMSTALL, 0, false);
	}
}

void psi_ttwu_dequeue(struct task_struct *p)
{
	if (static_branch_likely(&psi_disabled))
		return;

	/*
	 * If the task is being migrated to another CPU during wakeup, clear
	 * its sleep-state flags (such as TSK_IOWAIT) on the source CPU before
	 * set_task_cpu() updates task_cpu(p).
	 */
	if (unlikely(p->psi_flags & (TSK_IOWAIT | TSK_MEMSTALL))) {
		struct rq *rq = cpu_rq(task_cpu(p));
		unsigned int clear;

		raw_spin_lock(&rq->lock);
		clear = p->psi_flags & (TSK_IOWAIT | TSK_MEMSTALL);
		if (clear & TSK_MEMSTALL)
			p->psi_memstall_migrated = 1;
		if (clear)
			psi_task_change(p, clear, 0);
		raw_spin_unlock(&rq->lock);
	}
}

void psi_task_change(struct task_struct *task, int clear, int set)
{
	int cpu = task_cpu(task);
	struct psi_group *group;
	void *iter = NULL;

	if (!task->pid)
		return;

	if (((task->psi_flags & set) ||
	     (task->psi_flags & clear) != clear) &&
	    !psi_bug) {
		printk_deferred(KERN_ERR "psi: inconsistent task state! task=%d:%s cpu=%d psi_flags=%x clear=%x set=%x\n",
				task->pid, task->comm, cpu,
				task->psi_flags, clear, set);
		psi_bug = 1;
	}

	task->psi_flags &= ~clear;
	task->psi_flags |= set;

	while ((group = iterate_groups(task, &iter)))
		psi_group_change(group, cpu, clear, set, true);
}

void psi_task_switch(struct task_struct *prev, struct task_struct *next,
		     bool sleep)
{
	struct psi_group *group;
	int cpu = task_cpu(prev);
	void *iter = NULL;

	if (next->pid) {
		if ((next->psi_flags & TSK_ONCPU) && !psi_bug) {
			printk_deferred(KERN_ERR "psi: inconsistent task state! task=%d:%s cpu=%d psi_flags=%x\n",
					next->pid, next->comm, cpu,
					next->psi_flags);
			psi_bug = 1;
		}

		next->psi_flags |= TSK_ONCPU;

		while ((group = iterate_groups(next, &iter))) {
			bool wake_clock = (next != rcu_access_pointer(group->poll_task));

			psi_group_change(group, cpu, 0, TSK_ONCPU, wake_clock);
		}
	}

	if (prev->pid) {
		int clear = TSK_ONCPU;
		int set = 0;

		if (!(prev->psi_flags & TSK_ONCPU) && !psi_bug) {
			printk_deferred(KERN_ERR "psi: inconsistent task state! task=%d:%s cpu=%d psi_flags=%x\n",
					prev->pid, prev->comm, cpu,
					prev->psi_flags);
			psi_bug = 1;
		}

		if (sleep) {
			clear |= TSK_RUNNING;
			if (prev->in_iowait)
				set |= TSK_IOWAIT;
			if (prev->psi_flags & TSK_MEMSTALL)
				clear |= TSK_MEMSTALL_RUNNING;
		}

		prev->psi_flags &= ~clear;
		prev->psi_flags |= set;

		iter = NULL;
		while ((group = iterate_groups(prev, &iter)))
			psi_group_change(group, cpu, clear, set, sleep);
	}
}

void psi_memstall_tick(struct task_struct *task, int cpu)
{
	struct psi_group *group;
	void *iter = NULL;

	if (static_branch_likely(&psi_disabled))
		return;

	while ((group = iterate_groups(task, &iter))) {
		struct psi_group_cpu *groupc;

		groupc = per_cpu_ptr(group->pcpu, cpu);
		write_seqcount_begin(&groupc->seq);
		record_times(groupc, cpu, true);
		write_seqcount_end(&groupc->seq);
	}
}

void psi_memstall_enter(unsigned long *flags)
{
	struct rq *rq;

	if (static_branch_likely(&psi_disabled))
		return;

	*flags = current->psi_flags & TSK_MEMSTALL;
	if (*flags)
		return;
	if (current->flags & PF_MEMALLOC)
		return;

	local_irq_disable();
	rq = this_rq();
	raw_spin_lock(&rq->lock);
	psi_task_change(current, 0, TSK_MEMSTALL | TSK_MEMSTALL_RUNNING);
	raw_spin_unlock_irq(&rq->lock);
}

void psi_memstall_leave(unsigned long *flags)
{
	struct rq *rq;

	if (static_branch_likely(&psi_disabled))
		return;

	if (*flags)
		return;
	if (current->flags & PF_MEMALLOC)
		return;

	local_irq_disable();
	rq = this_rq();
	raw_spin_lock(&rq->lock);
	psi_task_change(current, TSK_MEMSTALL | TSK_MEMSTALL_RUNNING, 0);
	raw_spin_unlock_irq(&rq->lock);
}

#ifdef CONFIG_CGROUPS
int psi_cgroup_alloc(struct cgroup *cgrp)
{
	if (static_branch_likely(&psi_disabled))
		return 0;

	cgrp->psi.pcpu = alloc_percpu(struct psi_group_cpu);
	if (!cgrp->psi.pcpu)
		return -ENOMEM;
	group_init(&cgrp->psi);
	return 0;
}

void psi_cgroup_free(struct cgroup *cgrp)
{
	if (static_branch_likely(&psi_disabled))
		return;

	cancel_delayed_work_sync(&cgrp->psi.avgs_work);
	free_percpu(cgrp->psi.pcpu);
	del_timer_sync(&cgrp->psi.poll_timer);
}

void cgroup_move_task(struct task_struct *task, struct css_set *to)
{
	unsigned int task_flags;
	unsigned long flags;
	struct rq *rq;

	if (static_branch_likely(&psi_disabled)) {
		rcu_assign_pointer(task->cgroups, to);
		return;
	}

	rq = task_rq_lock(task, &flags);

	task_flags = task->psi_flags;
	if (task_flags)
		psi_task_change(task, task_flags, 0);

	rcu_assign_pointer(task->cgroups, to);

	if (task_flags)
		psi_task_change(task, 0, task_flags);

	task_rq_unlock(rq, task, &flags);
}
#endif /* CONFIG_CGROUPS */

int psi_show(struct seq_file *m, struct psi_group *group, enum psi_res res)
{
	bool only_full = false;
	int full;
	u64 now;

	if (static_branch_likely(&psi_disabled))
		return -EOPNOTSUPP;

	if (res == PSI_CPU)
		only_full = true;

	mutex_lock(&group->avgs_lock);

	now = sched_clock();

	collect_percpu_times(group, PSI_AVGS, NULL);
	if (now >= group->avg_next_update)
		group->avg_next_update = update_averages(group, now);

	for (full = 0; full < 2 - only_full; full++) {
		unsigned long avg[3];
		u64 total;
		int w;

		for (w = 0; w < 3; w++)
			avg[w] = group->avg[res * 2 + full][w];
		total = div_u64(group->total[PSI_AVGS][res * 2 + full],
				NSEC_PER_USEC);

		seq_printf(m, "%s avg10=%lu.%02lu avg60=%lu.%02lu avg300=%lu.%02lu total=%llu\n",
			   full ? "full" : "some",
			   LOAD_INT(avg[0]), LOAD_FRAC(avg[0]),
			   LOAD_INT(avg[1]), LOAD_FRAC(avg[1]),
			   LOAD_INT(avg[2]), LOAD_FRAC(avg[2]),
			   total);
	}

	mutex_unlock(&group->avgs_lock);

	return 0;
}

struct psi_trigger *psi_trigger_create(struct psi_group *group,
			char *buf, size_t nbytes, enum psi_res res)
{
	struct psi_trigger *t;
	enum psi_states state;
	u32 threshold_us;
	u32 win_size_us;

	if (static_branch_likely(&psi_disabled))
		return ERR_PTR(-EOPNOTSUPP);

	if (sscanf(buf, "some %u %u", &threshold_us, &win_size_us) == 2)
		state = res * 2 + PSI_IO_SOME;
	else if (sscanf(buf, "full %u %u", &threshold_us, &win_size_us) == 2)
		state = res * 2 + PSI_IO_FULL;
	else
		return ERR_PTR(-EINVAL);

	if (state >= PSI_NONIDLE || state == PSI_CPU_FULL)
		return ERR_PTR(-EINVAL);

	if (win_size_us < 50000 || win_size_us > 10000000)
		return ERR_PTR(-EINVAL);

	if (!threshold_us || threshold_us > win_size_us)
		return ERR_PTR(-EINVAL);

	t = kmalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return ERR_PTR(-ENOMEM);

	t->group = group;
	t->state = state;
	t->threshold = threshold_us * NSEC_PER_USEC;
	t->win_size = win_size_us * NSEC_PER_USEC;
	t->event = 0;
	t->pending_event = false;
	init_waitqueue_head(&t->event_wait);
	kref_init(&t->refcount);

	mutex_lock(&group->trigger_lock);

	collect_percpu_times(group, PSI_POLL, NULL);
	t->win_start = sched_clock();
	t->win_time = group->total[PSI_POLL][state];
	t->last_event_time = t->win_start - t->win_size;

	if (!rcu_access_pointer(group->poll_task)) {
		struct task_struct *task;

		task = kthread_create(psi_poll_worker, group, "psimon");
		if (IS_ERR(task)) {
			kfree(t);
			mutex_unlock(&group->trigger_lock);
			return ERR_CAST(task);
		}
		group->polling_until = 0;
		group->polling_next_update = ULLONG_MAX;
		del_timer_sync(&group->poll_timer);
		atomic_set(&group->poll_scheduled, 0);
		atomic_set(&group->poll_wakeup, 0);
		rcu_assign_pointer(group->poll_task, task);
		wake_up_process(task);
	}

	if (!group->nr_triggers[state])
		group->polling_total[state] = t->win_time;
	list_add(&t->node, &group->triggers[state]);
	group->poll_min_period = min(group->poll_min_period ? : ULLONG_MAX,
		div_u64(t->win_size, 10));
	group->nr_triggers[state]++;
	group->poll_states |= (1 << state);

	mutex_unlock(&group->trigger_lock);

	return t;
}

static void psi_trigger_destroy(struct kref *ref)
{
	struct psi_trigger *t = container_of(ref, struct psi_trigger, refcount);
	struct psi_group *group = t->group;
	struct task_struct *task_to_destroy = NULL;
	enum psi_states state = t->state;
	struct psi_trigger *tmp;
	u64 period = ULLONG_MAX;
	int s;

	mutex_lock(&group->trigger_lock);

	if (!list_empty(&t->node)) {
		list_del(&t->node);
		group->nr_triggers[state]--;
		if (!group->nr_triggers[state])
			group->poll_states &= ~(1 << state);
	}

	for (s = 0; s < NR_PSI_STATES - 1; s++) {
		list_for_each_entry(tmp, &group->triggers[s], node)
			period = min(period, div_u64(tmp->win_size, 10));
	}
	group->poll_min_period = period == ULLONG_MAX ? 0 : period;

	if (!group->poll_states) {
		group->polling_until = 0;
		group->polling_next_update = ULLONG_MAX;
		task_to_destroy = rcu_dereference_protected(
				group->poll_task,
				lockdep_is_held(&group->trigger_lock));
		rcu_assign_pointer(group->poll_task, NULL);
		del_timer_sync(&group->poll_timer);
		atomic_set(&group->poll_scheduled, 0);
	}

	mutex_unlock(&group->trigger_lock);

	if (task_to_destroy)
		kthread_stop(task_to_destroy);

	kfree(t);
}

void psi_trigger_replace(void **trigger_ptr, struct psi_trigger *new)
{
	struct psi_trigger *old = *trigger_ptr;

	if (static_branch_likely(&psi_disabled))
		return;

	rcu_assign_pointer(*trigger_ptr, new);
	if (old)
		kref_put(&old->refcount, psi_trigger_destroy);
}

unsigned int psi_trigger_poll(void **trigger_ptr,
			      struct file *file, poll_table *wait)
{
	struct psi_trigger *t;
	unsigned int ret = DEFAULT_POLLMASK;

	if (static_branch_likely(&psi_disabled))
		return DEFAULT_POLLMASK | POLLERR | POLLPRI;

	rcu_read_lock();

	t = rcu_dereference(*trigger_ptr);
	if (!t) {
		rcu_read_unlock();
		return DEFAULT_POLLMASK | POLLERR | POLLPRI;
	}
	kref_get(&t->refcount);

	rcu_read_unlock();

	poll_wait(file, &t->event_wait, wait);

	if (cmpxchg(&t->event, 1, 0) == 1)
		ret |= POLLPRI;

	kref_put(&t->refcount, psi_trigger_destroy);

	return ret;
}

static int psi_io_show(struct seq_file *m, void *v)
{
	return psi_show(m, &psi_system, PSI_IO);
}

static int psi_memory_show(struct seq_file *m, void *v)
{
	return psi_show(m, &psi_system, PSI_MEM);
}

static int psi_cpu_show(struct seq_file *m, void *v)
{
	return psi_show(m, &psi_system, PSI_CPU);
}

static int psi_io_open(struct inode *inode, struct file *file)
{
	return single_open(file, psi_io_show, NULL);
}

static int psi_memory_open(struct inode *inode, struct file *file)
{
	return single_open(file, psi_memory_show, NULL);
}

static int psi_cpu_open(struct inode *inode, struct file *file)
{
	return single_open(file, psi_cpu_show, NULL);
}

static ssize_t psi_write(struct file *file, const char __user *user_buf,
			 size_t nbytes, loff_t *ppos, enum psi_res res)
{
	char buf[32];
	size_t buf_size;
	struct seq_file *seq;
	struct psi_trigger *new;

	if (static_branch_likely(&psi_disabled))
		return -EOPNOTSUPP;

	if (!nbytes)
		return -EINVAL;

	buf_size = min(nbytes, sizeof(buf) - 1);
	if (copy_from_user(buf, user_buf, buf_size))
		return -EFAULT;

	buf[buf_size] = '\0';

	seq = file->private_data;

	mutex_lock(&seq->lock);

	new = psi_trigger_create(&psi_system, buf, nbytes, res);
	if (IS_ERR(new)) {
		mutex_unlock(&seq->lock);
		return PTR_ERR(new);
	}

	psi_trigger_replace(&seq->private, new);

	mutex_unlock(&seq->lock);

	return nbytes;
}

static ssize_t psi_io_write(struct file *file, const char __user *user_buf,
			    size_t nbytes, loff_t *ppos)
{
	return psi_write(file, user_buf, nbytes, ppos, PSI_IO);
}

static ssize_t psi_memory_write(struct file *file, const char __user *user_buf,
				size_t nbytes, loff_t *ppos)
{
	return psi_write(file, user_buf, nbytes, ppos, PSI_MEM);
}

static ssize_t psi_cpu_write(struct file *file, const char __user *user_buf,
			     size_t nbytes, loff_t *ppos)
{
	return psi_write(file, user_buf, nbytes, ppos, PSI_CPU);
}

static unsigned int psi_fop_poll(struct file *file, poll_table *wait)
{
	struct seq_file *seq = file->private_data;

	return psi_trigger_poll(&seq->private, file, wait);
}

static int psi_fop_release(struct inode *inode, struct file *file)
{
	struct seq_file *seq = file->private_data;

	psi_trigger_replace(&seq->private, NULL);
	return single_release(inode, file);
}

static const struct file_operations psi_io_fops = {
	.open           = psi_io_open,
	.read           = seq_read,
	.llseek         = seq_lseek,
	.write          = psi_io_write,
	.poll           = psi_fop_poll,
	.release        = psi_fop_release,
};

static const struct file_operations psi_memory_fops = {
	.open           = psi_memory_open,
	.read           = seq_read,
	.llseek         = seq_lseek,
	.write          = psi_memory_write,
	.poll           = psi_fop_poll,
	.release        = psi_fop_release,
};

static const struct file_operations psi_cpu_fops = {
	.open           = psi_cpu_open,
	.read           = seq_read,
	.llseek         = seq_lseek,
	.write          = psi_cpu_write,
	.poll           = psi_fop_poll,
	.release        = psi_fop_release,
};

static int __init psi_proc_init(void)
{
	if (!psi_enable)
		return 0;

	if (!delayed_work_pending(&psi_system.avgs_work))
		schedule_delayed_work(&psi_system.avgs_work, PSI_FREQ);

	proc_mkdir("pressure", NULL);
	proc_create("pressure/io", 0666, NULL, &psi_io_fops);
	proc_create("pressure/memory", 0666, NULL, &psi_memory_fops);
	proc_create("pressure/cpu", 0666, NULL, &psi_cpu_fops);
	return 0;
}
module_init(psi_proc_init);
