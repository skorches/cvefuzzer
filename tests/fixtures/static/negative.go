// Scanner input only. The fixture does not open any network connections.
package fixture

import (
	"crypto/tls"
	other "example.invalid/tls"
)

var defaults = tls.Config{}
var verifiedTLS12 = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: false}
var verifiedTLS13 = tls.Config{MinVersion: tls.VersionTLS13}

// Fields with the same names on an unrelated type are outside the rule.
type settings struct {
	InsecureSkipVerify bool
	MinVersion         uint16
}

var unrelated = settings{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
var unrelatedPackage = other.Config{InsecureSkipVerify: true, MinVersion: other.VersionTLS10}
var unrelatedConstant = tls.Config{MinVersion: other.VersionTLS11}
