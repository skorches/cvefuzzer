// Scanner input only. The fixture does not open any network connections.
package fixture

import (
	secure "crypto/tls"
	"crypto/x509"
	"example.invalid/tls"
)

var skipVerification = &secure.Config{
	InsecureSkipVerify: true,
	RootCAs:            x509.NewCertPool(),
}

var legacyTLS10 = secure.Config{MinVersion: secure.VersionTLS10}
var unrelatedPackageInTest = tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
var unrelatedConstantInTest = secure.Config{MinVersion: tls.VersionTLS10}
