// SPDX-License-Identifier: GPL-2.0-only
/* Explicit per-UID outbound IPv4/IPv6 firewall. No information masking. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/bitmap.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/skbuff.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#define FIRST_APP_UID 10000U
#define NUM_APP_UIDS 10000U
#define MASK_CHARS (NUM_APP_UIDS / 4)

static DECLARE_BITMAP(blocked, NUM_APP_UIDS);
static DEFINE_RWLOCK(policy_lock);
static bool enabled;
static atomic64_t dropped = ATOMIC64_INIT(0);

/* Each hex digit encodes four successive UIDs, low bit first. */
static int set_policy(const char *val, const struct kernel_param *kp)
{
	unsigned long *next;
	size_t n = strlen(val);
	unsigned int i, j;
	int digit;

	if (n && val[n - 1] == '\n')
		n--;
	if (n != MASK_CHARS)
		return -EINVAL;
	next = kcalloc(BITS_TO_LONGS(NUM_APP_UIDS), sizeof(*next), GFP_KERNEL);
	if (!next)
		return -ENOMEM;
	for (i = 0; i < MASK_CHARS; i++) {
		if (val[i] >= '0' && val[i] <= '9')
			digit = val[i] - '0';
		else if (val[i] >= 'a' && val[i] <= 'f')
			digit = val[i] - 'a' + 10;
		else
			digit = -1;
		if (digit < 0) {
			kfree(next);
			return -EINVAL;
		}
		for (j = 0; j < 4; j++)
			if (digit & BIT(j))
				__set_bit(4 * i + j, next);
	}
	write_lock_bh(&policy_lock);
	bitmap_copy(blocked, next, NUM_APP_UIDS);
	WRITE_ONCE(enabled, !bitmap_empty(next, NUM_APP_UIDS));
	write_unlock_bh(&policy_lock);
	kfree(next);
	return 0;
}

static int get_policy(char *buf, const struct kernel_param *kp)
{
	static const char hex[] = "0123456789abcdef";
	unsigned int i, j, digit;

	read_lock_bh(&policy_lock);
	for (i = 0; i < MASK_CHARS; i++) {
		digit = 0;
		for (j = 0; j < 4; j++)
			if (test_bit(4 * i + j, blocked))
				digit |= BIT(j);
		buf[i] = hex[digit];
	}
	read_unlock_bh(&policy_lock);
	buf[MASK_CHARS] = '\n';
	buf[MASK_CHARS + 1] = '\0';
	return MASK_CHARS + 1;
}

static int get_dropped(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%lld\n", (long long)atomic64_read(&dropped));
}

static const struct kernel_param_ops policy_ops = {
	.set = set_policy, .get = get_policy,
};
static const struct kernel_param_ops stats_ops = {
	.get = get_dropped,
};
module_param_cb(block_mask, &policy_ops, NULL, 0600);
MODULE_PARM_DESC(block_mask, "2500-digit hexadecimal UID 10000-19999 block bitmap");
module_param_cb(dropped_packets, &stats_ops, NULL, 0400);

static unsigned int guard_out(void *priv, struct sk_buff *skb,
			      const struct nf_hook_state *state)
{
	const struct sock *sk = state->sk;
	unsigned int uid;
	bool deny;

	if (!READ_ONCE(enabled))
		return NF_ACCEPT;
	if (!sk || !sk_fullsock(sk))
		sk = skb->sk;
	if (!sk || !sk_fullsock(sk))
		return NF_ACCEPT;
	uid = __kuid_val(READ_ONCE(sk->sk_uid));
	if (uid < FIRST_APP_UID || uid >= FIRST_APP_UID + NUM_APP_UIDS)
		return NF_ACCEPT;
	read_lock_bh(&policy_lock);
	deny = test_bit(uid - FIRST_APP_UID, blocked);
	read_unlock_bh(&policy_lock);
	if (deny) {
		atomic64_inc(&dropped);
		return NF_DROP;
	}
	return NF_ACCEPT;
}

static const struct nf_hook_ops guard_hooks[] = {
	{ .hook = guard_out, .pf = NFPROTO_IPV4, .hooknum = NF_INET_LOCAL_OUT,
	  .priority = NF_IP_PRI_FILTER },
	{ .hook = guard_out, .pf = NFPROTO_IPV6, .hooknum = NF_INET_LOCAL_OUT,
	  .priority = NF_IP6_PRI_FILTER },
};

static int __init guard_init(void)
{
	int ret = nf_register_net_hooks(&init_net, guard_hooks, ARRAY_SIZE(guard_hooks));
	if (ret)
		return ret;
	pr_info("uid_network_guard: IPv4/IPv6 outbound UID firewall loaded\n");
	return 0;
}
static void __exit guard_exit(void)
{
	nf_unregister_net_hooks(&init_net, guard_hooks, ARRAY_SIZE(guard_hooks));
	pr_info("uid_network_guard: unloaded\n");
}
module_init(guard_init);
module_exit(guard_exit);
MODULE_DESCRIPTION("Opt-in per-UID outbound IP firewall");
MODULE_AUTHOR("Network Privacy Guard contributors");
MODULE_LICENSE("GPL");
