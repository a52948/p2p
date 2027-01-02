//go:build !windows

package main

func (a *Agent) maybeStartRemoteDesktop(virtualIP string) {}
