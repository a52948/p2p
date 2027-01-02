//go:build !windows && !linux

package main

func (a *Agent) maybeStartRemoteDesktop(virtualIP string) {}
