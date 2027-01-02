//go:build !linux && !darwin

package main

func (a *Agent) maybeStartLocalConsole(virtualIP string) {}
