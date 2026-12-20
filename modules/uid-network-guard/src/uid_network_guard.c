// SPDX-License-Identifier: GPL-2.0-only
/* Access control for explicit network metadata queries only. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/bitmap.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/tracepoint.h>

#define FIRST_APP_UID 10000U
#define NUM_APP_UIDS 10000U
#define MASK_CHARS (NUM_APP_UIDS / 4)

static DECLARE_BITMAP(blocked, NUM_APP_UIDS);
static DEFINE_RWLOCK(policy_lock);
static bool enabled;
static atomic64_t denied_total = ATOMIC64_INIT(0);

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

static int get_denied_total(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%lld\n", (long long)atomic64_read(&denied_total));
}

static const struct kernel_param_ops policy_ops = {
	.set = set_policy, .get = get_policy,
};
static const struct kernel_param_ops stats_ops = {
	.get = get_denied_total,
};
module_param_cb(query_mask, &policy_ops, NULL, 0600);
MODULE_PARM_DESC(query_mask, "2500-digit hexadecimal UID 10000-19999 query restriction bitmap");
module_param_cb(denied_queries, &stats_ops, NULL, 0400);

static struct tracepoint *query_gate;

static void find_gate(struct tracepoint *tp, void *unused)
{
	if (!strcmp(tp->name, "uid_netquery_access_v1"))
		query_gate = tp;
}

static void check_query(void *unused, unsigned int uid, int *denied)
{
	bool restricted;

	if (!READ_ONCE(enabled) || uid < FIRST_APP_UID ||
	    uid >= FIRST_APP_UID + NUM_APP_UIDS)
		return;
	read_lock_bh(&policy_lock);
	restricted = test_bit(uid - FIRST_APP_UID, blocked);
	read_unlock_bh(&policy_lock);
	if (restricted) {
		*denied = 1;
		atomic64_inc(&denied_total);
	}
}

static int __init guard_init(void)
{
	for_each_kernel_tracepoint(find_gate, NULL);
	if (!query_gate) {
		pr_err("uid_network_guard: missing GKI query access point v1\n");
		return -ENODEV;
	}
	return tracepoint_probe_register(query_gate, check_query, NULL);
}
static void __exit guard_exit(void)
{
	tracepoint_probe_unregister(query_gate, check_query, NULL);
	tracepoint_synchronize_unregister();
}
module_init(guard_init);
module_exit(guard_exit);
MODULE_DESCRIPTION("Owner UID network metadata access policy");
MODULE_AUTHOR("Network Privacy Guard contributors");
MODULE_LICENSE("GPL");
