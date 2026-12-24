"""Synthetic run records shared by the tests."""

START = 1_800_000_000.0


def connection(remote="8.8.8.8", port=443, process="curl", parents=(), **changes):
    row = dict(process=process, pid=50, parents=list(parents), proto="TCP", local="192.0.2.5", lport=50000,
               remote=remote, rport=port, opened=START + 1, closed=START + 2, measured=True,
               rx=100, tx=10, retrans=0)
    return dict(row, **changes)


def summary(index=1, key="k", **changes):
    started = START + index * 100
    base = dict(id=f"20270115-08{index:04}-0000{index:02x}", name="npm", key=key, status="finished", exit=0,
                started=started, updated=started + 5, ended=started + 5, trace=None,
                coverage=dict(protocols=["TCP", "UDP"], lost=False, truncated=False,
                              unknown=0, unaddressed=0, surviving=0))
    return dict(base, **changes)
