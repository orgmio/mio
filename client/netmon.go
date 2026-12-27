package client

import (
	"net"
	"slices"
	"strings"
	"time"
)

func isNoiseInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"docker", "veth", "br-", "virbr", "awdl", "llw", "bridge", "vboxnet", "vmnet"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// networkFingerprint 采集当前活跃非回环网卡与有效 IP 列表，用于跨平台检测网络环境切换。
func networkFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var entries []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isNoiseInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			entries = append(entries, iface.Name+":"+ip.String())
		}
	}
	slices.Sort(entries)
	return strings.Join(entries, ",")
}

// runNetworkMonitor 周期性检测网卡/IP 变更或系统休眠唤醒（墙钟跳变），变化时触发 onChange。
func runNetworkMonitor(stop <-chan struct{}, interval time.Duration, initialFP string, snap func() string, nowFn func() time.Time, onChange func()) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	if snap == nil {
		snap = networkFingerprint
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	prevFP := initialFP
	if prevFP == "" {
		prevFP = snap()
	}
	lastNow := nowFn()
	lastWall := lastNow.Round(0)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			cur := nowFn()
			curWall := cur.Round(0)
			wallDelta := curWall.Sub(lastWall)
			monoDelta := cur.Sub(lastNow)
			lastNow = cur
			lastWall = curWall

			// 系统休眠唤醒时墙钟推进显著大于单调时钟推进。
			slept := wallDelta-monoDelta > 5*time.Second
			fp := snap()
			changed := fp != prevFP
			prevFP = fp
			if slept || changed {
				onChange()
			}
		}
	}
}
