"""Install measurement hooks in the disposable static library before CMake."""
from pathlib import Path
import sys

path = Path(sys.argv[1])
s = path.read_text()
if path.name == 'native-build.sh':
    pin = next(line for line in s.splitlines() if line.startswith('fetch_pin https://github.com/ngtcp2/ngtcp2.git '))
    hook = 'python3 "' + str(Path(__file__).resolve()) + '" "$W/src/ngtcp2/lib/ngtcp2_conn.c"'
    path.write_text(s.replace(pin, pin+'\n'+hook))
else:
    for stage, call, count in [
        (0, 'conn_recv_ack(conn, pktns, &fr.ack, pkt_ts, ts)', 3),
        (1, 'ngtcp2_acktr_add(acktr, pkt_num, require_ack, ts)', 1),
        (2, 'conn_on_pkt_sent(conn, pktns, rtbent)', 2),
        (2, 'conn_on_pkt_sent(conn, pktns, ent)', 1),
        (3, 'conn_recv_datagram(conn, &fr.datagram)', 1),
    ]:
        stmt = 'rv = '+call+';'
        if s.count(stmt) != count:
            raise RuntimeError(stmt)
        s = s.replace(stmt, '''{
          unsigned long long nq_start = nq_tick();
          %s
          nq_tock(%d, nq_start, 1);
        }''' % (stmt, stage))
    path.write_text('''extern unsigned long long nq_tick(void);
extern void nq_tock(int, unsigned long long, int);
''' + s)
