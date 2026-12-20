// SPDX-License-Identifier: GPL-2.0-only
/* Explicit access-control point for read-only network metadata requests.
 * No subscriber: permit. The policy module may only add a denial.
 */
#include <linux/module.h>
#include <linux/cred.h>
#include <linux/tracepoint.h>
#include <linux/uid_netquery.h>

DECLARE_TRACE(uid_netquery_access_v1,
              TP_PROTO(unsigned int uid, int *denied),
              TP_ARGS(uid, denied));
DEFINE_TRACE(uid_netquery_access_v1,
             TP_PROTO(unsigned int uid, int *denied),
             TP_ARGS(uid, denied));

bool uid_netquery_denied(void)
{
	unsigned int uid;
	int denied = 0;

	if (!trace_uid_netquery_access_v1_enabled())
		return false;
	uid = __kuid_val(current_uid());
	if (uid >= 10000 && uid < 20000)
		trace_uid_netquery_access_v1(uid, &denied);
	return denied != 0;
}
