/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PSI_TYPES_H
#define _LINUX_PSI_TYPES_H

#include <linux/kref.h>
#include <linux/kthread.h>
#include <linux/seqlock.h>
#include <linux/types.h>
#include <linux/ktime.h>
#include <linux/wait.h>

#ifdef CONFIG_PSI

enum psi_task_count {
	NR_IOWAIT,
	NR_MEMSTALL,
	NR_RUNNING,
	NR_ONCPU,
	NR_MEMSTALL_RUNNING,
	NR_PSI_TASK_COUNTS = 5,
};

#define TSK_IOWAIT		(1 << NR_IOWAIT)
#define TSK_MEMSTALL		(1 << NR_MEMSTALL)
#define TSK_RUNNING		(1 << NR_RUNNING)
#define TSK_ONCPU		(1 << NR_ONCPU)
#define TSK_MEMSTALL_RUNNING	(1 << NR_MEMSTALL_RUNNING)

enum psi_res {
	PSI_IO,
	PSI_MEM,
	PSI_CPU,
	NR_PSI_RESOURCES = 3,
};

enum psi_states {
	PSI_IO_SOME,
	PSI_IO_FULL,
	PSI_MEM_SOME,
	PSI_MEM_FULL,
	PSI_CPU_SOME,
	PSI_CPU_FULL,
	PSI_NONIDLE,
	NR_PSI_STATES = 7,
};

enum psi_aggregators {
	PSI_AVGS = 0,
	PSI_POLL,
	NR_PSI_AGGREGATORS,
};

struct psi_group_cpu {
	seqcount_t seq;
	unsigned int tasks[NR_PSI_TASK_COUNTS];
	u32 state_mask;
	u32 times[NR_PSI_STATES];
	u64 state_start;
	u32 times_prev[NR_PSI_AGGREGATORS][NR_PSI_STATES];
};

struct psi_trigger {
	enum psi_states state;
	u64 threshold;
	u64 win_size;
	u64 last_event_time;
	u64 win_start;
	u64 win_time;
	wait_queue_head_t event_wait;
	int event;
	struct list_head node;
	struct psi_group *group;
	struct kref refcount;
	bool pending_event;
};

struct psi_group {
	struct psi_group_cpu __percpu *pcpu;
	struct mutex avgs_lock;
	u64 avg_total[NR_PSI_STATES - 1];
	u64 avg_last_update;
	u64 avg_next_update;
	struct delayed_work avgs_work;
	unsigned long avg[NR_PSI_STATES - 1][3];
	u64 total[NR_PSI_AGGREGATORS][NR_PSI_STATES - 1];

	struct mutex trigger_lock;
	struct list_head triggers[NR_PSI_STATES - 1];
	u32 nr_triggers[NR_PSI_STATES - 1];
	u32 poll_states;
	u64 poll_min_period;
	u64 polling_total[NR_PSI_STATES - 1];
	u64 polling_next_update;
	u64 polling_until;
	struct task_struct __rcu *poll_task;
	struct timer_list poll_timer;
	wait_queue_head_t poll_wait;
	atomic_t poll_wakeup;
	atomic_t poll_scheduled;
};

#else /* CONFIG_PSI */

struct psi_group { };

#endif /* CONFIG_PSI */

#endif /* _LINUX_PSI_TYPES_H */
