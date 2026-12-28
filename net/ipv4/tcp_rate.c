// SPDX-License-Identifier: GPL-2.0-only
#include <net/tcp.h>

static inline u32 tcp_stamp_us_delta(u32 t1, u32 t0)
{
	return max_t(s32, t1 - t0, 0);
}

/* Snapshot the current delivery information in the skb, to generate
 * a rate sample later when the skb is (s)acked in tcp_rate_skb_delivered().
 */
void tcp_rate_skb_sent(struct sock *sk, struct sk_buff *skb)
{
	struct tcp_sock *tp = tcp_sk(sk);

	if (!tp->packets_out) {
		tp->first_tx_mstamp  = skb->skb_mstamp;
		tp->delivered_mstamp = skb->skb_mstamp;
	}

	TCP_SKB_CB(skb)->header.tx.first_tx_mstamp =
		tp->first_tx_mstamp.stamp_us;
	TCP_SKB_CB(skb)->header.tx.delivered_mstamp =
		tp->delivered_mstamp.stamp_us;
	TCP_SKB_CB(skb)->header.tx.delivered = tp->delivered;
	TCP_SKB_CB(skb)->header.tx.is_app_limited = tp->app_limited ? 1 : 0;
}

/* When an skb is sacked or acked, we fill in the rate sample with the (prior)
 * delivery information when the skb was last transmitted.
 */
void tcp_rate_skb_delivered(struct sock *sk, struct sk_buff *skb,
			    struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct tcp_skb_cb *scb = TCP_SKB_CB(skb);

	if (!scb->header.tx.delivered_mstamp)
		return;

	if (!rs->prior_delivered ||
	    after(scb->header.tx.delivered, rs->prior_delivered)) {
		rs->prior_delivered  = scb->header.tx.delivered;
		rs->prior_mstamp.stamp_us = scb->header.tx.delivered_mstamp;
		rs->prior_mstamp.stamp_jiffies = skb->skb_mstamp.stamp_jiffies;
		rs->is_app_limited   = scb->header.tx.is_app_limited;
		rs->is_retrans	     = scb->sacked & TCPCB_RETRANS;

		/* Find the duration of the "send phase" of this window: */
		rs->snd_interval_us =
			tcp_stamp_us_delta(skb->skb_mstamp.stamp_us,
					   scb->header.tx.first_tx_mstamp);

		/* Record send time of most recently ACKed packet: */
		tp->first_tx_mstamp  = skb->skb_mstamp;
	}
	/* Mark off the skb delivered once it's sacked to avoid being
	 * used again when it's cumulatively acked.
	 */
	if (scb->sacked & TCPCB_SACKED_ACKED)
		scb->header.tx.delivered_mstamp = 0;
}

/* Update the connection delivery information and generate a rate sample. */
void tcp_rate_gen(struct sock *sk, u32 delivered, u32 lost,
		  bool is_sack_reneg, struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 snd_us, rcv_us;

	/* Clear app limited if bubble is acked and gone. */
	if (tp->app_limited && after(tp->delivered, tp->app_limited))
		tp->app_limited = 0;

	if (delivered)
		skb_mstamp_get(&tp->delivered_mstamp);

	rs->acked_sacked = delivered;	/* freshly ACKed or SACKed */
	rs->losses = lost;		/* newly lost packets */

	if (!rs->prior_mstamp.stamp_us || is_sack_reneg) {
		rs->delivered = -1;
		rs->interval_us = -1;
		return;
	}
	rs->delivered   = tp->delivered - rs->prior_delivered;

	snd_us = rs->snd_interval_us;				/* send phase */
	rcv_us = tcp_stamp_us_delta(tp->delivered_mstamp.stamp_us,
				    rs->prior_mstamp.stamp_us);	/* recv phase */
	rs->interval_us = max(snd_us, rcv_us);

	if (unlikely(rs->interval_us < tcp_min_rtt(tp))) {
		if (!rs->is_retrans)
			pr_debug("tcp rate: %ld %d %u %u %u\n",
				 rs->interval_us, rs->delivered,
				 inet_csk(sk)->icsk_ca_state,
				 tp->rx_opt.sack_ok, tcp_min_rtt(tp));
		rs->interval_us = -1;
		return;
	}

	/* Record the last non-app-limited or the highest app-limited bw */
	if (!rs->is_app_limited ||
	    ((u64)rs->delivered * tp->rate_interval_us >=
	     (u64)tp->rate_delivered * rs->interval_us)) {
		tp->rate_delivered = rs->delivered;
		tp->rate_interval_us = rs->interval_us;
		tp->rate_app_limited = rs->is_app_limited;
	}
}

/* If a gap is detected between sends, mark the socket as app-limited. */
void tcp_rate_check_app_limited(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);

	if (/* We have less than one packet to send. */
	    tp->write_seq - tp->snd_nxt < tp->mss_cache &&
	    /* Nothing in sending host memory */
	    !tcp_write_queue_empty(sk) &&
	    /* Packets are in flight */
	    tp->packets_out &&
	    /* We are not in loss recovery */
	    !tcp_in_cwnd_reduction(sk))
		tp->app_limited = (tp->delivered + tp->packets_out) ? : 1;
}
