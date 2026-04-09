package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/rivo/tview"
)

// State Constants
type ConnState int

const (
	STATE_CLOSED ConnState = iota
	STATE_SYN_SENT
	STATE_ESTABLISHED
	STATE_FIN_WAIT
)

func (c ConnState) String() string {
	switch c {
	case STATE_CLOSED:
		return "CLOSED"
	case STATE_SYN_SENT:
		return "SYN_SENT"
	case STATE_ESTABLISHED:
		return "ESTABLISHED"
	case STATE_FIN_WAIT:
		return "FIN_WAIT"
	default:
		return "UNKNOWN"
	}
}

// Connection Struct for tracking a conversation
type Connection struct {
	SrcIP     string
	DstIP     string
	SrcPort   uint16
	DstPort   uint16
	State     ConnState
	BytesSent int
	StartTime time.Time
	LastSeen  time.Time
	RTTms     int64
	Losses    int
}

type PacketLog struct {
	Timestamp string `json:"timestamp"`
	SrcIP     string `json:"src_ip"`
	DstIP     string `json:"dst_ip"`
	SrcPort   uint16 `json:"src_port"`
	DstPort   uint16 `json:"dst_port"`
	Flags     string `json:"flags"`
	Type      string `json:"type"`
	Bytes     int    `json:"bytes"`
	RTT       int64  `json:"rtt_ms"`
}

var (
	// Tracker Mutexes
	connMutex sync.Mutex
	logMutex  sync.Mutex

	// Tracker States
	connections    = make(map[string]*Connection)
	synTime        = make(map[string]time.Time)
	lastSeq        = make(map[string]uint32)
	lossCount      = make(map[string]int)
	lastPayloadLen = make(map[string]uint32)

	// JSON Logs
	packetLogs []PacketLog
)

func main() {
	iface := flag.String("interface", "eth0", "Network interface to monitor")
	filter := flag.String("filter", "host 192.168.1.XXX and tcp port 443", "BPF filter string")
	exportFile := flag.String("export", "logs.json", "JSON export filename")
	flag.Parse()

	// 1. Packet processing happens in the background.
	go startPacketCapture(*iface, *filter)

	// 2. Dashboard starts on the main thread
	app := tview.NewApplication()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		app.Stop()
	}()

	app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		if event.Rune() == 'q' || event.Key() == tcell.KeyEsc {
			app.Stop()
		}
		return event
	})

	table := tview.NewTable().SetBorders(true)

	headers := []string{"Connection", "State", "RTT (ms)", "Bytes", "Losses", "Duration"}
	for i, h := range headers {
		table.SetCell(0, i, tview.NewTableCell(h).
			SetTextColor(tcell.ColorYellow).
			SetAlign(tview.AlignCenter))
	}

	go func() {
		for {
			time.Sleep(time.Second)
			app.QueueUpdateDraw(func() {
				updateTable(table)
			})
		}
	}()

	go func() {
		for {
			time.Sleep(30 * time.Second)
			connMutex.Lock()
			for key, conn := range connections {
				if time.Since(conn.LastSeen) > 2*time.Minute {
					delete(connections, key)
					// Unidirectional keys for the map cleanup
					srcKey := fmt.Sprintf("%s:%d", conn.SrcIP, conn.SrcPort)
					dstKey := fmt.Sprintf("%s:%d", conn.DstIP, conn.DstPort)
					delete(lastSeq, srcKey)
					delete(lastSeq, dstKey)
					delete(lastPayloadLen, srcKey)
					delete(lastPayloadLen, dstKey)
					delete(lossCount, srcKey)
					delete(lossCount, dstKey)
				}
			}
			for key, t := range synTime {
				if time.Since(t) > 10*time.Second {
					delete(synTime, key)
				}
			}
			connMutex.Unlock()
		}
	}()

	go func() {
		for {
			time.Sleep(5 * time.Minute)
			logMutex.Lock()
			if len(packetLogs) > 10000 {
				packetLogs = packetLogs[len(packetLogs)-10000:]
			}
			logMutex.Unlock()
		}
	}()

	// Blocks until app is quit (Ctrl+C usually triggers this cleanly if intercepted, or Q)
	// We'll let tview manage the UI until termination
	if err := app.SetRoot(table, true).Run(); err != nil {
		panic(err)
	}

	// 3. Export to JSON after the application closes
	logMutex.Lock()
	snapshot := make([]PacketLog, len(packetLogs))
	copy(snapshot, packetLogs)
	logMutex.Unlock()

	exportToJSON(snapshot, *exportFile)
}

// ---- COMPONENT 1: PACKET CAPTURE ----

func startPacketCapture(device, filter string) {
	snapshotLen := int32(65535)
	promiscuous := false
	timeout := pcap.BlockForever

	handle, err := pcap.OpenLive(device, snapshotLen, promiscuous, timeout)
	if err != nil {
		// Log fatal writes to stdout which interferes with tview, but if we fail to open, we want to crash early.
		if appErrLog, appErr := os.OpenFile("error.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666); appErr == nil {
			appErrLog.WriteString(fmt.Sprintf("Failed to open %s: %v\n", device, err))
			appErrLog.Close()
		}
		return
	}
	defer handle.Close()

	if err := handle.SetBPFFilter(filter); err != nil {
		if f, e := os.OpenFile("error.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666); e == nil {
			f.WriteString(fmt.Sprintf("BPF filter error: %v\n", err))
			f.Close()
		}
		return
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		analyzePacket(packet)
	}
}

// ---- COMPONENT 2: ANALYSIS & STATE UPDATES ----

func analyzePacket(packet gopacket.Packet) {
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	tcpLayer := packet.Layer(layers.LayerTypeTCP)

	if ipLayer == nil || tcpLayer == nil {
		return
	}

	ip, _ := ipLayer.(*layers.IPv4)
	tcp, _ := tcpLayer.(*layers.TCP)

	// Update State Thread-safely
	connMutex.Lock()

	conn := updateState(ip, tcp)
	rtt := trackRTT(tcp, ip, conn)
	detectLoss(ip, tcp, conn)

	flags := getTCPFlags(tcp)
	pktType := classifyPacket(tcp)

	connMutex.Unlock()

	// Append to logs
	logMutex.Lock()
	packetLogs = append(packetLogs, PacketLog{
		Timestamp: time.Now().Format(time.RFC3339),
		SrcIP:     ip.SrcIP.String(),
		DstIP:     ip.DstIP.String(),
		SrcPort:   uint16(tcp.SrcPort),
		DstPort:   uint16(tcp.DstPort),
		Flags:     flags,
		Type:      pktType,
		Bytes:     len(tcp.Payload),
		RTT:       rtt,
	})
	logMutex.Unlock()
}

func updateState(ip *layers.IPv4, tcp *layers.TCP) *Connection {
	var key string
	// A generic bidirectional connection key
	srcStr := fmt.Sprintf("%s:%d", ip.SrcIP, tcp.SrcPort)
	dstStr := fmt.Sprintf("%s:%d", ip.DstIP, tcp.DstPort)
	if srcStr > dstStr {
		key = dstStr + "<->" + srcStr
	} else {
		key = srcStr + "<->" + dstStr
	}

	conn, exists := connections[key]
	if !exists {
		conn = &Connection{
			SrcIP:     ip.SrcIP.String(),
			DstIP:     ip.DstIP.String(),
			SrcPort:   uint16(tcp.SrcPort),
			DstPort:   uint16(tcp.DstPort),
			StartTime: time.Now(),
		}
		connections[key] = conn
	}

	conn.LastSeen = time.Now()

	switch {
	case tcp.SYN && !tcp.ACK:
		conn.State = STATE_SYN_SENT
	case tcp.SYN && tcp.ACK:
		conn.State = STATE_ESTABLISHED
	case tcp.FIN:
		conn.State = STATE_FIN_WAIT
	case tcp.RST:
		conn.State = STATE_CLOSED
	}

	conn.BytesSent += len(tcp.Payload)
	return conn
}

func trackRTT(tcp *layers.TCP, ip *layers.IPv4, conn *Connection) int64 {
	if tcp.SYN && !tcp.ACK {
		key := fmt.Sprintf("%s:%d", ip.DstIP, tcp.DstPort)
		synTime[key] = time.Now()
	}

	if tcp.SYN && tcp.ACK {
		key := fmt.Sprintf("%s:%d", ip.SrcIP, tcp.SrcPort)
		if t, ok := synTime[key]; ok {
			conn.RTTms = time.Since(t).Milliseconds()
			delete(synTime, key)
		}
	}
	return conn.RTTms
}

func detectLoss(ip *layers.IPv4, tcp *layers.TCP, conn *Connection) {
	key := fmt.Sprintf("%s:%d", ip.SrcIP, tcp.SrcPort)

	if len(tcp.Payload) > 0 {
		if last, ok := lastSeq[key]; ok {
			expected := last + lastPayloadLen[key]
			if tcp.Seq > expected {
				lossCount[key]++
				conn.Losses = lossCount[key]
			}
		}
		lastSeq[key] = tcp.Seq
		lastPayloadLen[key] = uint32(len(tcp.Payload))
	}
}

func getTCPFlags(tcp *layers.TCP) string {
	flags := ""
	if tcp.SYN {
		flags += "SYN "
	}
	if tcp.ACK {
		flags += "ACK "
	}
	if tcp.FIN {
		flags += "FIN "
	}
	if tcp.RST {
		flags += "RST "
	}
	if tcp.PSH {
		flags += "PSH "
	}
	return strings.TrimSpace(flags)
}

func classifyPacket(tcp *layers.TCP) string {
	switch {
	case tcp.SYN && !tcp.ACK:
		return "🤝 [CONNECTION START]"
	case tcp.SYN && tcp.ACK:
		return "🤝 [CONNECTION ACCEPT]"
	case tcp.FIN:
		return "🔴 [CONNECTION CLOSE]"
	case tcp.RST:
		return "⚡ [RESET]"
	case len(tcp.Payload) == 0 && tcp.ACK:
		return "💓 [KEEPALIVE/ACK]"
	case len(tcp.Payload) > 0:
		return fmt.Sprintf("📦 [DATA %d bytes]", len(tcp.Payload))
	default:
		return "❓ [UNKNOWN]"
	}
}

// ---- COMPONENT 3: DASHBOARD ----

func updateTable(table *tview.Table) {
	connMutex.Lock()
	defer connMutex.Unlock()

	for i := table.GetRowCount() - 1; i > 0; i-- {
		table.RemoveRow(i)
	}

	var activeConns []*Connection
	for _, conn := range connections {
		activeConns = append(activeConns, conn)
	}

	// Sort by recently active connections
	sort.Slice(activeConns, func(i, j int) bool {
		return activeConns[i].LastSeen.After(activeConns[j].LastSeen)
	})

	for row, conn := range activeConns {
		if row >= 20 { // Max rows to display
			break
		}
		r := row + 1
		connStr := fmt.Sprintf("%s:%d <-> %s:%d", conn.SrcIP, conn.SrcPort, conn.DstIP, conn.DstPort)

		table.SetCell(r, 0, tview.NewTableCell(connStr).SetAlign(tview.AlignLeft))
		table.SetCell(r, 1, tview.NewTableCell(conn.State.String()).SetAlign(tview.AlignCenter))
		table.SetCell(r, 2, tview.NewTableCell(fmt.Sprintf("%d", conn.RTTms)).SetAlign(tview.AlignCenter))
		table.SetCell(r, 3, tview.NewTableCell(fmt.Sprintf("%d", conn.BytesSent)).SetAlign(tview.AlignCenter))
		table.SetCell(r, 4, tview.NewTableCell(fmt.Sprintf("%d", conn.Losses)).SetAlign(tview.AlignCenter))

		dur := time.Since(conn.StartTime).Round(time.Second)
		table.SetCell(r, 5, tview.NewTableCell(dur.String()).SetAlign(tview.AlignCenter))
	}
}

// ---- COMPONENT 4: EXPORT ----

func exportToJSON(logs []PacketLog, filename string) {
	file, err := os.Create(filename)
	if err != nil {
		fmt.Printf("Error creating export file: %v\n", err)
		return
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	encoder.Encode(logs)

	fmt.Printf("\n✅ Exported %d packets to %s\n", len(logs), filename)
}
