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

// ---- STATE TYPES & CONSTANTS ----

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

type GlobalMetrics struct {
	TotalPackets int
	TotalBytes   int
	TotalLoss    int
	TotalRTTms   int64
	RTTCount     int

	ActiveConns int
	AvgRTT      int64

	RTTSeries []int64
}

// ---- GLOBALS & MUTEXES ----

var (
	connMutex sync.Mutex
	logMutex  sync.Mutex

	connections    = make(map[string]*Connection)
	synTime        = make(map[string]time.Time)
	lastSeq        = make(map[string]uint32)
	lossCount      = make(map[string]int)
	lastPayloadLen = make(map[string]uint32)

	packetLogs []PacketLog

	metrics = &GlobalMetrics{}
	alerts  []string
)

// ---- MAIN ENGINE ----

func main() {
	iface := flag.String("interface", "eth0", "Network interface to monitor")
	filterParam := flag.String("filter", "host 192.168.1.XXX and tcp port 443", "BPF filter string")
	exportFile := flag.String("export", "logs.json", "JSON export filename")
	flag.Parse()

	// 1. Packet logic in background
	go startPacketCapture(*iface, *filterParam)

	// 2. Advanced Multi-Panel Layout System
	app := tview.NewApplication()

	table := tview.NewTable().SetBorders(true).SetBordersColor(tcell.ColorDarkGray)
	table.SetTitle(" 🌐 Active Connections ").SetTitleColor(tcell.ColorLightSkyBlue)

	stats := tview.NewTextView().SetDynamicColors(true)
	stats.SetTitle(" 📊 Global Stats ").SetBorder(true).SetTitleColor(tcell.ColorGold)

	logs := tview.NewTextView().SetDynamicColors(true).SetScrollable(true)
	logs.SetTitle(" 🚨 Alerts & Events ").SetBorder(true).SetTitleColor(tcell.ColorLightCoral)

	// Constructing the flex boundaries
	topFlex := tview.NewFlex().SetDirection(tview.FlexColumn).
		AddItem(table, 0, 3, true).
		AddItem(stats, 30, 0, false)

	mainFlex := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(topFlex, 0, 2, true).
		AddItem(logs, 0, 1, false)

	// App & Interrupt Capture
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

	// Refresher Node
	go func() {
		for {
			time.Sleep(1 * time.Second)
			app.QueueUpdateDraw(func() {
				updateDashboard(table, stats, logs)
			})
		}
	}()

	// GC and Leaks Preventers
	go func() {
		for {
			time.Sleep(30 * time.Second)
			connMutex.Lock()
			for key, conn := range connections {
				if time.Since(conn.LastSeen) > 2*time.Minute {
					delete(connections, key)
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

	// Run Application Execution Loop
	if err := app.SetRoot(mainFlex, true).Run(); err != nil {
		panic(err)
	}

	// Final State JSON Drop
	logMutex.Lock()
	snapshot := make([]PacketLog, len(packetLogs))
	copy(snapshot, packetLogs)
	logMutex.Unlock()

	exportToJSON(snapshot, *exportFile)
}

// ---- ENGINE LAYER: CAPTURE & ANALYZE ----

func startPacketCapture(device, filter string) {
	snapshotLen := int32(65535)
	promiscuous := false
	timeout := pcap.BlockForever

	handle, err := pcap.OpenLive(device, snapshotLen, promiscuous, timeout)
	if err != nil {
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

func analyzePacket(packet gopacket.Packet) {
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	tcpLayer := packet.Layer(layers.LayerTypeTCP)

	if ipLayer == nil || tcpLayer == nil {
		return
	}

	ip, _ := ipLayer.(*layers.IPv4)
	tcp, _ := tcpLayer.(*layers.TCP)

	connMutex.Lock()

	conn := updateState(ip, tcp)
	rtt := trackRTT(tcp, ip, conn)
	detectLoss(ip, tcp, conn)

	// Metrics Calculation
	metrics.TotalPackets++
	metrics.TotalBytes += len(tcp.Payload)
	metrics.ActiveConns = len(connections)

	var tl int
	for _, l := range lossCount {
		tl += l
	}
	metrics.TotalLoss = tl

	// Alert Engine
	bidirKey := fmt.Sprintf("%s:%d<->%s:%d", conn.SrcIP, conn.SrcPort, conn.DstIP, conn.DstPort)

	// Alert detection (if thresholds crossed)
	if conn.Losses > 5 {
		addAlert(fmt.Sprintf("[red]High packet loss:[-] %s", bidirKey))
	}
	if conn.RTTms > 200 {
		addAlert(fmt.Sprintf("[orange]High RTT (🐢):[-] %s", bidirKey))
	}

	flags := getTCPFlags(tcp)
	pktType := classifyPacket(tcp)

	connMutex.Unlock()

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

// Alerts deduplicator
func addAlert(msg string) {
	stamp := time.Now().Format("15:04:05")
	formatted := fmt.Sprintf("\\[[gray]%s[-]\\] %s", stamp, msg)

	if len(alerts) == 0 || alerts[len(alerts)-1] != formatted {
		alerts = append(alerts, formatted)
		if len(alerts) > 50 {
			alerts = alerts[len(alerts)-50:]
		}
	}
}

func updateState(ip *layers.IPv4, tcp *layers.TCP) *Connection {
	var key string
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

			metrics.TotalRTTms += conn.RTTms
			metrics.RTTCount++
			if metrics.RTTCount > 0 {
				metrics.AvgRTT = metrics.TotalRTTms / int64(metrics.RTTCount)
			}

			metrics.RTTSeries = append(metrics.RTTSeries, conn.RTTms)
			if len(metrics.RTTSeries) > 50 {
				metrics.RTTSeries = metrics.RTTSeries[len(metrics.RTTSeries)-50:]
			}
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

// ---- DASHBOARD RENDERING ----

func drawRTTGraph(series []int64) string {
	bars := []rune(" ▂▃▄▅▆▇█")
	result := ""

	for _, v := range series {
		idx := int(v / 10)
		if idx >= len(bars) {
			idx = len(bars) - 1
		}
		result += string(bars[idx])
	}
	return result
}

func updateDashboard(table *tview.Table, stats *tview.TextView, logs *tview.TextView) {
	connMutex.Lock()
	defer connMutex.Unlock()

	// 1. Stats Panel Build
	statsText := fmt.Sprintf("\n [ivory]Packets:[-] [skyblue]%d[-]\n"+
		" [ivory]Bytes:[-]   [skyblue]%d[-]\n"+
		" [ivory]Active:[-]  [skyblue]%d[-]\n"+
		" [ivory]Loss:[-]    [red]%d[-]\n"+
		" [ivory]Avg RTT:[-] [gold]%d ms[-]\n\n"+
		" [gold]RTT Sparkline:[-]\n [lightgreen]%s[-]",
		metrics.TotalPackets,
		metrics.TotalBytes,
		metrics.ActiveConns,
		metrics.TotalLoss,
		metrics.AvgRTT,
		drawRTTGraph(metrics.RTTSeries),
	)
	stats.SetText(statsText)

	// 2. Alert Panel Build
	var alertText string
	for i := len(alerts) - 1; i >= 0; i-- {
		alertText += alerts[i] + "\n"
	}
	logs.SetText(alertText)

	// 3. Render Table
	for i := table.GetRowCount() - 1; i > 0; i-- {
		table.RemoveRow(i)
	}

	headers := []string{"Connection", "State", "RTT", "Bytes", "Loss", "Dur"}
	for i, h := range headers {
		table.SetCell(0, i, tview.NewTableCell(h).
			SetTextColor(tcell.ColorGold).
			SetAlign(tview.AlignCenter).
			SetSelectable(false))
	}

	var activeConns []*Connection
	for _, conn := range connections {
		activeConns = append(activeConns, conn)
	}

	sort.Slice(activeConns, func(i, j int) bool {
		return activeConns[i].LastSeen.After(activeConns[j].LastSeen)
	})

	for row, conn := range activeConns {
		if row >= 20 {
			break
		}
		r := row + 1
		connStr := fmt.Sprintf("%s:%d <-> %s:%d", conn.SrcIP, conn.SrcPort, conn.DstIP, conn.DstPort)

		stateCell := tview.NewTableCell(conn.State.String()).SetAlign(tview.AlignCenter)
		switch conn.State {
		case STATE_ESTABLISHED:
			stateCell.SetTextColor(tcell.ColorGreen)
		case STATE_FIN_WAIT:
			stateCell.SetTextColor(tcell.ColorYellow)
		case STATE_CLOSED:
			stateCell.SetTextColor(tcell.ColorCrimson)
		case STATE_SYN_SENT:
			stateCell.SetTextColor(tcell.ColorOrange)
		}

		table.SetCell(r, 0, tview.NewTableCell(connStr).SetAlign(tview.AlignLeft).SetTextColor(tcell.ColorIvory))
		table.SetCell(r, 1, stateCell)
		table.SetCell(r, 2, tview.NewTableCell(fmt.Sprintf("%d ms", conn.RTTms)).SetAlign(tview.AlignCenter).SetTextColor(tcell.ColorDarkCyan))
		table.SetCell(r, 3, tview.NewTableCell(fmt.Sprintf("%d", conn.BytesSent)).SetAlign(tview.AlignCenter).SetTextColor(tcell.ColorSilver))

		lossColor := tcell.ColorGreen
		if conn.Losses > 0 {
			lossColor = tcell.ColorRed
		}
		table.SetCell(r, 4, tview.NewTableCell(fmt.Sprintf("%d", conn.Losses)).SetAlign(tview.AlignCenter).SetTextColor(lossColor))

		dur := time.Since(conn.StartTime).Round(time.Second)
		table.SetCell(r, 5, tview.NewTableCell(dur.String()).SetAlign(tview.AlignCenter).SetTextColor(tcell.ColorGray))
	}
}

// ---- JSON EXPORT CORE ----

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
