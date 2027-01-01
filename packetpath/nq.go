package quic

import "github.com/sagernet/quic-go/internal/monotime"

// NQEngineName identifies this transport while retaining the upstream Go API.
const NQEngineName = "NQ"

// Enter only after the handshake, path selection and MTU probe checks.
// A send turn can end at any point, including a full socket queue or error.
func (c *Conn) nqSend(now monotime.Time) error {
	if c.config.EnableDatagrams && c.sentPacketHandler.NQBeginBurst(now) {
		defer c.sentPacketHandler.NQEndBurst()
	}
	if caps:=c.conn.capabilities(); caps.GSO {
		return c.sendPacketsWithGSO(now,caps.R1GSOOverhead)
	}
	return c.sendPacketsWithoutGSO(now)
}
