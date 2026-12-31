#!/bin/sh
# import-keys.sh - give rpm every key of RPM-GPG-KEY-unmask, on a host whose
# rpm trusts one of ours already.  Run by the timer the postinstall sets (see
# there for why).
#
# rpm's database is locked until the transaction that brings this package is
# over, and rpm does not wait for that lock (EL 8 to 10).  So again every half
# a minute, for up to half an hour: an update of the whole host takes longer
# than any delay chosen beforehand.

KEYS=/etc/pki/rpm-gpg/RPM-GPG-KEY-unmask

rpm -qa 'gpg-pubkey*' --qf '%{SUMMARY}\n' | grep -q oss@unmask.sh || exit 0

n=0
while [ "$n" -lt 60 ]; do
    rpm --import "$KEYS" 2>/dev/null && exit 0
    n=$((n + 1))
    sleep 30
done
exit 1
