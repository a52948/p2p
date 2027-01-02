//go:build !windows && !linux && !darwin

package main

func (a *Agent) maybeStartRemoteDesktop(virtualIP string) {}
