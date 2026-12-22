// Package brand holds the product name so it can be changed in one place.
package brand

const Name = "envx"

// Version is overridden at release time with -ldflags "-X …/brand.Version=…".
var Version = "0.2.0"
