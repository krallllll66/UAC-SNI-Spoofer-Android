package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/base"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/obfs4"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/snowflake"
	"gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/transports/webtunnel"
)

const (
	version = "uac-pt 1.0"

	methodWebTunnel = "webtunnel"
	methodObfs4     = "obfs4"
	methodSnowflake = "snowflake"

	fragmentAuto = "auto"
	fragmentOn   = "on"
	fragmentOff  = "off"

	fragmentHeadStart = 400 * time.Millisecond

	reportPrefix = "uac-pt"
)

var (
	fragmentMode  = flag.String("frag", fragmentAuto, "split the WebTunnel ClientHello: auto, on or off")
	fragmentBytes = flag.Int("fraglen", 64, "target size of one ClientHello piece")
	fragmentDelay = flag.Int("fragdelay", 0, "milliseconds between ClientHello pieces")
)

func main() {
	flag.Parse()
	ptInfo, err := pt.ClientSetup(nil)
	if err != nil {
		log.Fatal(err)
	}
	if ptInfo.ProxyURL != nil {
		pt.ProxyError("proxy is not supported")
		os.Exit(1)
	}
	pt.ReportVersion("uac-pt", version)
	stateDir, err := pt.MakeStateDir()
	if err != nil {
		log.Fatal(err)
	}

	transports := map[string]base.Transport{
		methodWebTunnel: webtunnel.Transport,
		methodObfs4:     new(obfs4.Transport),
		methodSnowflake: new(snowflake.Transport),
	}
	listeners := make([]net.Listener, 0)
	shutdown := make(chan struct{})
	var wg sync.WaitGroup
	for _, methodName := range ptInfo.MethodNames {
		transport, known := transports[methodName]
		if !known {
			pt.CmethodError(methodName, "no such method")
			continue
		}
		factory, err := transport.ClientFactory(stateDir)
		if err != nil {
			pt.CmethodError(methodName, err.Error())
			continue
		}
		factory.OnEvent(func(event base.TransportEvent) {
			pt.Log(pt.LogSeverityNotice, fmt.Sprintf("%s event method=%s %s", reportPrefix, methodName, event.String()))
		})
		ln, err := pt.ListenSocks("tcp", "127.0.0.1:0")
		if err != nil {
			pt.CmethodError(methodName, err.Error())
			continue
		}
		go socksAcceptLoop(methodName, factory, ln, shutdown, &wg)
		pt.Cmethod(methodName, ln.Version(), ln.Addr())
		listeners = append(listeners, ln)
	}
	pt.CmethodsDone()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGTERM)

	if os.Getenv("TOR_PT_EXIT_ON_STDIN_CLOSE") == "1" {
		go func() {
			if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
				log.Printf("calling io.Copy(io.Discard, os.Stdin) returned error: %v", err)
			}
			sigChan <- syscall.SIGTERM
		}()
	}

	<-sigChan
	for _, ln := range listeners {
		ln.Close()
	}
	close(shutdown)
	wg.Wait()
}

func socksAcceptLoop(method string, factory base.ClientFactory, ln *pt.SocksListener, shutdown chan struct{}, wg *sync.WaitGroup) {
	defer ln.Close()
	for {
		conn, err := ln.AcceptSocks()
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				continue
			}
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			handler := make(chan struct{})
			go func() {
				defer close(handler)
				handle(method, factory, conn)
			}()
			select {
			case <-shutdown:
			case <-handler:
			}
		}()
	}
}

func handle(method string, factory base.ClientFactory, conn *pt.SocksConn) {
	key := bridgeKey(method, conn)
	started := time.Now()
	remote, split, err := dial(method, factory, conn)
	elapsed := time.Since(started).Milliseconds()
	if err != nil {
		report(method, key, "fail", elapsed, false, err.Error())
		conn.Reject()
		return
	}
	defer remote.Close()
	result := "ok"
	if method == methodSnowflake {
		result = "started"
	}
	report(method, key, result, elapsed, split, "")
	conn.Grant(nil)
	copyLoop(conn, remote)
	report(method, key, "closed", time.Since(started).Milliseconds(), split, "")
}

func bridgeKey(method string, conn *pt.SocksConn) string {
	if method == methodWebTunnel {
		if raw, ok := conn.Req.Args.Get("url"); ok {
			if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
				return parsed.Hostname()
			}
		}
	}
	return conn.Req.Target
}

func report(method, key, result string, millis int64, split bool, reason string) {
	line := fmt.Sprintf("%s dial method=%s key=%s result=%s ms=%d split=%t", reportPrefix, method, key, result, millis, split)
	if reason != "" {
		line += " reason=" + strings.Join(strings.Fields(reason), " ")
	}
	pt.Log(pt.LogSeverityNotice, line)
}

type dialResult struct {
	conn  net.Conn
	split bool
	err   error
}

func dial(method string, factory base.ClientFactory, conn *pt.SocksConn) (net.Conn, bool, error) {
	if method != methodWebTunnel {
		args, err := factory.ParseArgs(&conn.Req.Args)
		if err != nil {
			return nil, false, err
		}
		remote, err := factory.Dial("tcp", conn.Req.Target, dialDirect, args)
		return remote, false, err
	}
	bridgeArgs := webTunnelArgs(conn.Req.Args)
	attempt := func(split bool) dialResult {
		args, err := factory.ParseArgs(&bridgeArgs)
		if err != nil {
			return dialResult{nil, split, err}
		}
		dialFn := dialPublic
		if split {
			dialFn = func(network, address string) (net.Conn, error) {
				plain, err := dialPublic(network, address)
				if err != nil {
					return nil, err
				}
				return newFragmentConn(plain, *fragmentBytes, time.Duration(*fragmentDelay)*time.Millisecond), nil
			}
		}
		remote, err := factory.Dial("tcp", conn.Req.Target, dialFn, args)
		return dialResult{remote, split, err}
	}
	switch *fragmentMode {
	case fragmentOff:
		result := attempt(false)
		return result.conn, false, result.err
	case fragmentOn:
		result := attempt(true)
		return result.conn, true, result.err
	}
	return race(attempt)
}

func webTunnelArgs(original pt.Args) pt.Args {
	args := pt.Args{}
	for key, values := range original {
		args[key] = append([]string(nil), values...)
	}
	if _, chosen := args.Get("utls"); !chosen {
		args.Add("utls", "none")
	}
	return args
}

func race(attempt func(split bool) dialResult) (net.Conn, bool, error) {
	results := make(chan dialResult, 2)
	go func() { results <- attempt(false) }()
	timer := time.NewTimer(fragmentHeadStart)
	defer timer.Stop()
	pending := 1
	splitStarted := false
	startSplit := func() {
		if !splitStarted {
			splitStarted = true
			pending++
			go func() { results <- attempt(true) }()
		}
	}
	var firstErr error
	for pending > 0 {
		select {
		case <-timer.C:
			startSplit()
		case result := <-results:
			pending--
			if result.err == nil {
				if pending > 0 {
					go func() {
						if late := <-results; late.conn != nil {
							late.conn.Close()
						}
					}()
				}
				return result.conn, result.split, nil
			}
			if firstErr == nil {
				firstErr = result.err
			}
			startSplit()
		}
	}
	return nil, true, firstErr
}

func copyLoop(socks, remote io.ReadWriter) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(socks, remote)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(remote, socks)
		done <- struct{}{}
	}()
	<-done
}
