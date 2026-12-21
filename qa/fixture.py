"""Produce deterministic synthetic QA samples through the actual Sillage engine."""
import json
import hashlib
import math
from pathlib import Path
import random
import sys
import tempfile
import time
from unittest.mock import patch

sys.dont_write_bytecode = True
QA = Path(__file__).resolve().parent
sys.path.insert(0, str(QA.parent / 'scope'))
import engine

MIB = 2**20
# Name, group, parent PID, base CPU, RSS MiB.
PROCESSES = {
    401: ('Safari', 'Safari', 1, 5, 420),
    402: ('Safari Web Content', 'Safari', 401, 12, 677),
    403: ('Safari Networking', 'Safari', 401, 3, 119),
    411: ('Spotify', 'Spotify', 1, 4, 380),
    412: ('Spotify Helper', 'Spotify', 411, 5, 152),
    421: ('Mail', 'Mail', 1, 2, 324),
    431: ('Slack', 'Slack', 1, 12, 480),
    432: ('Slack Helper (Renderer)', 'Slack', 431, 7, 522),
    441: ('Dropbox', 'Dropbox', 1, 4, 378),
    451: ('Code', 'Visual Studio Code', 1, 16, 390),
    452: ('Code Helper (Plugin)', 'Visual Studio Code', 451, 8, 648),
    461: ('Terminal', 'Terminal', 1, 2, 124),
    471: ('Photos', 'Photos', 1, 3, 886),
    481: ('Finder', 'Finder', 1, 1, 199),
    491: ('mDNSResponder', 'mDNSResponder', 1, 0.5, 21),
    501: ('Tailscale', 'Tailscale', 1, 4, 167),
    511: ('Xcode', 'Xcode', 1, 18, 1230),
    521: ('Messages', 'Messages', 1, 1, 194),
    531: ('Music', 'Music', 1, 3, 147),
}

# PID, peer, port, transport, link, base KiB/sec received and sent, start tick
SOCKETS = [
    (403,'104.16.132.229',443,'TCP','en0',264,20,0),
    (403,'2606:4700:4700::1111',443,'UDP','en0',207,10,0),
    (403,'142.250.72.14',443,'TCP','en0',30,6,0),
    (403,'151.101.1.69',443,'TCP','en0',69,4,26),
    (403,'104.18.2.6',443,'TCP','en0',11,1,60),
    (412,'35.186.224.24',443,'TCP','en0',56,1,0),
    (411,'192.168.50.21',8009,'TCP','en0',4,68,11),
    (421,'17.57.145.5',993,'TCP','en0',4,1,41),
    (431,'13.32.10.7',443,'TCP','en0',34,3,0),
    (432,'54.240.194.1',443,'TCP','en0',17,5,10),
    (441,'162.125.1.18',443,'TCP','en0',46,144,0),
    (452,'140.82.112.3',443,'TCP','en0',12,8,0),
    (451,'127.0.0.1',5240,'TCP','lo0',2,3,24),
    (461,'10.1.0.14',22,'TCP','utun3',24,2,15),
    (471,'17.248.145.34',443,'TCP','en0',163,17,0),
    (481,'192.168.50.2',445,'TCP','en0',12,6,0),
    (491,'192.168.50.1',53,'UDP','en0',1,1,0),
    (501,'34.117.59.81',41641,'UDP','en0',28,5,0),
    (511,'17.253.14.242',443,'TCP','en0',35,15,0),
    (521,'2620:149:a44:201::42',5223,'TCP','en0',2,1,72),
    (531,'17.253.26.236',443,'TCP','en0',60,5,77),
    (451,'*',5240,'TCP','lo0',0,0,24),
    (461,'*',8080,'TCP','en0',0,0,17),
    (501,'*',42042,'TCP','utun3',0,0,0),
]


def identity(started):
    # Fabricated metadata for the fake process only. Never inspect the host.
    return dict(pid=401, started=started, executable="Safari",
                path="/Applications/Safari.app/Contents/MacOS/Safari",
                bundlePath="/Applications/Safari.app", bundleName="Safari",
                bundleID="com.apple.Safari", identifier="com.apple.Safari", version="27.2",
                developer="Apple", teamID="", signing="Apple", hardened=True, signature="valid",
                architectures=["x86_64", "arm64e"], size=3579616, warnings=[],
                sha256=hashlib.sha256(b"Synthetic QA fixture, not an executable").hexdigest())


def pulse(t, events):
    return sum(height * math.exp(-abs(t-peak)/(width if t >= peak else .5*width))
               for peak, width, height in events)


def traffic(rnd, tick, i, pid, dr, dt):
    # Independent app bursts on top of a variable low background. The earlier
    # five-minute comparison has a different mix of work and fewer peers.
    if i == 0:
        dr += pulse(tick, [(-84,4,2200),(-42,3,1800),(-27,2,730),
                           (9,3.5,2800),(26,5.3,5450),(41,1.9,1550),
                           (66,3.5,3250),(82,2.7,6010),(98,4.8,2400)])
    if pid == 471:
        dr += pulse(tick, [(-93,3,1700),(-55,6,2070),(32,2.8,1970),
                           (46,3,3050),(77,2.5,1500),(94,3.5,1650)])
        dt += pulse(tick, [(-90,6,690),(20,3.8,880),(86,2,430)])
    if pid == 441:
        dt += pulse(tick, [(-97,6,525),(-37,3,880),(13,5,554),(34,3,451),(92,7,800)])
        if 53 <= tick <= 59:
            dt += 3150
    if pid == 432:
        dr += pulse(tick, [(-53,3,750),(4,2,690),(38,2,720),(73,1.3,950),(97,3,677)])
    if pid == 412 and tick % 8 in (0,1):
        dr *= 3.8
    dr *= rnd.uniform(.68,1.26) * (1 + .24*math.sin(.74*tick + 3*i))
    dt *= rnd.uniform(.76,1.29) * (1 + .14*math.cos(.52*tick + i))
    return round(3072*dr), round(3072*dt)


def create(host=None):
    rnd = random.Random(222)
    totals = {i: [0, 0] for i in range(len(SOCKETS))}
    links = {name: [0, 0] for name in ('en0','lo0','utun3')}
    with tempfile.TemporaryDirectory(dir=QA) as root:
        server = engine.Engine(root, host=host)
        try:
            trace = server.handle(dict(action="demoTrace"))
            prefs = server.handle(dict(action='preferences', pins=['Safari','Dropbox','Slack'],
                 saved=[dict(label='Public connections',view='flows',scope='internet',query=''),
                        dict(label='Safari activity',view='apps',scope='all',query='Safari')]))
            rules = server.handle(dict(action='rules'))
            end = int(time.time())
            server.start = end - 720
            for tick in range(-140,101):
                now = end - 300 + tick * 3
                procs = {}
                for pid, (name, app, ppid, cpu, rss) in PROCESSES.items():
                    load = rnd.uniform(88,134) if pid == 511 and 22 <= tick <= 42 else cpu * rnd.uniform(.65, 1.45)
                    if pid == 402:
                        rss += min(2450, max(0,tick-65)*300)
                    procs[pid] = dict(name=name, app=app, ppid=ppid, pid=pid, started=end-1700+pid,
                                     cpu=round(load,1), rss=round(rss*MIB*rnd.uniform(.99,1.01)))
                flows = []
                for i, (pid, peer, port, proto, link, dr, dt, begin) in enumerate(SOCKETS):
                    if begin and tick < begin:
                        continue
                    local = dict(lo0='127.0.0.1',en0='192.168.50.31',utun3='10.1.0.5')[link]
                    if ':' in peer:
                        local = 'fd00:127:2a::31'
                    listen = peer == '*'
                    owner = procs[pid]
                    rx, tx = traffic(rnd,tick,i,pid,dr,dt)
                    totals[i][0] += rx
                    totals[i][1] += tx
                    flows.append(dict(id=f"qa-{i}",app=owner['app'],name=owner['name'],pid=pid,
                        ppid=owner['ppid'], started=owner['started'],proto=proto, family=6 if ':' in peer else 4,
                        local=local, lport=port if listen else 51000 + i,
                        remote=peer, rport=0 if listen else port, interface=link,
                        state='LISTEN' if listen else ('CONNECTED' if proto=='UDP' else 'ESTABLISHED'),
                        rx=totals[i][0],tx=totals[i][1],drx=rx,dtx=tx,
                        service='QUIC' if proto=='UDP' and port==443 else '',
                        rtt=0 if listen or proto=='UDP' else round(rnd.uniform(.3,2) if link=='lo0'
                            else rnd.uniform(43,65) if link=='utun3' else rnd.uniform(6,35),1),
                        retrans=1460*sum(tick>=t for t in (45,87,100)) if i==3 else 0,
                        dretrans=1460 if i==3 and tick in (45,87,100) else 0,sockets=1))
                # Three short synthetic sync connections per tick plus the steady
                # peer reach 40 IPs as the sustained upload peaks. Let the real
                # rules create both events and retain their socket evidence.
                if 44 <= tick <= 56:
                    sync = next(f for f in flows if f['pid'] == 441)
                    for shard in range(3):
                        n = (tick - 44) * 3 + shard
                        rx, tx = 1640 + n * 19, 3880 + n * 32
                        flows.append(dict(sync, id=f'qa-sync-{n}', lport=53000+n,
                            remote=f'162.125.{24+shard}.{tick-40}', rx=rx, tx=tx, drx=rx, dtx=tx))
                interfaces = []
                for name, kind in [('en0','physical'),('utun3','tunnel'),('lo0','loopback')]:
                    group = [f for f in flows if f['interface'] == name]
                    a, b = [sum(f[key] for f in group) for key in ('drx','dtx')]
                    links[name][0] += a
                    links[name][1] += b
                    interfaces.append(dict(name=name, kind=kind, up=True, rx=links[name][0],
                                           tx=links[name][1],drx=a,dtx=b,rxErrors=0,txErrors=0))
                server.ingest(dict(ts=now,elapsed=3,processes=list(procs.values()),flows=flows,
                    sources=dict(network=True,processes=True,interfaces=True),
                    interfaces=interfaces,warnings=[],system=dict(cpu=round(18 + 4*math.sin(tick/5) +
                    rnd.uniform(0,4) + 9*(22<=tick<=42),1),cores=10,ram=32*2**30,
                    usedRam=round((17+tick/180+min(2.4,max(0,tick-65)*.29))*2**30))))
            server.flush()
            with patch.object(engine, 'now', return_value=end):
                result = dict(snapshot=server.handle(dict(action='snapshot',span=300)),trace=trace,
                    snapshotLong=server.handle(dict(action='snapshot',span=720)),
                    investigate=server.handle(dict(action='investigate',span=300)),
                    investigateLong=server.handle(dict(action='investigate',span=720)),
                    triage=server.handle(dict(action='triage',span=engine.WEEK)),
                    preferences=prefs,rules=rules,identity=identity(procs[401]['started']))
                result['cases'] = {str(n['id']):server.handle(dict(action='eventDetail',note=n['id']))
                    for g in result['triage']['groups'] for n in g['notes']}
                result['reviewEvidence'] = {
                    group['key']: server.handle(dict(
                        action='investigate', app=group['app'],
                        start=max(end - server.retention, group['first'] - 120),
                        end=min(end, group['last'] + 120)))
                    for group in result['triage']['groups']
                }
                result['publicEvidence'] = {
                    group['key']: server.handle(dict(
                        action='investigate', app=group['app'], scope='Internet',
                        start=max(end - server.retention, group['first'] - 120),
                        end=min(end, group['last'] + 120)))
                    for group in result['triage']['groups']
                }
                for name in ['connections','processes','signals','totals']:
                    result[name] = server.handle(dict(action='history',view=name,span=300))
        finally:
            server.stop()
    sample = result['snapshot']['sample']
    assert len(result['snapshot']['series']) == 101 and sample['listeners'] == 3
    assert sample['peers']==21 and result['signals']['total'] >= 4
    assert result['trace']['packets'] == 12
    assert len(sample['processes']) == 19 and len(result['totals']['rows']) >= 10
    assert sample['health']['samples'] > 10 and len(result['snapshot']['apps'][0]['spark']) == 30
    assert result['investigate']['previous']['available'] and result['investigate']['previous']['coverage'] >= 299
    assert result['investigate']['totals']['alerts'] >= 4
    assert {'spread', 'burst'} <= {s['kind'] for s in result['signals']['rows'] if s['app']=='Dropbox'}
    assert all(result['triage']['counts'][level] > 0 for level in ['urgent', 'review', 'info'])
    assert result['triage']['groups'][0]['app'] == 'Dropbox'
    assert result['snapshot']['triage']['counts'] == result['triage']['counts']
    (QA / 'fixture.json').write_text(json.dumps(result,allow_nan=False, separators=(',',':')))
    print(len(result['snapshot']['apps']), 'apps,', sample['peers'], 'peers,', sample['listeners'],
          'listeners,', [s['title'] for s in result['signals']['rows']])


if __name__ == '__main__':
    create()
