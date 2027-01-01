// Command passthroughseam calls the test-only passthrough seam from a program that is not a
// test binary. TestPassthroughSeamPanicsOutsideTests runs it and expects a panic.
package main

import "github.com/mkilijanek/artex/traffic"

func main() { new(traffic.Traffic).PassthroughHostForTest("victim.invalid") }
