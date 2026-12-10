/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package connection

// Keys of the apps Secret of Docs and Drive that point them to a file scanner
// (lsn-operator ADR-0018). They are also the default secretKeys of
// malwareDetection.fileScanner in the STARTX charts of Docs and Drive.
const (
	// KeyFileScannerURL is the URL of the scanner, such as http://filescanner.<ns>.svc.
	KeyFileScannerURL = "fileScannerURL"
	// KeyFileScannerIssuer is the name of the app in the JWT_ISSUER_KEYS of the scanner.
	KeyFileScannerIssuer = "fileScannerIssuer"
	// KeyFileScannerPrivateKey is the Ed25519 private seed of the app, base64url.
	KeyFileScannerPrivateKey = "fileScannerPrivateKey"
	// KeyFileScannerWebhookURL is the origin of the app as the scanner reaches it: the
	// internal Service of its backend. The chart adds the webhook path.
	KeyFileScannerWebhookURL = "fileScannerWebhookURL"
)

// FileScannerValues are the malwareDetection values of the chart of Docs or Drive that
// switch the app to the file scanner, with its settings read from the apps Secret.
func FileScannerValues(appsSecret string) map[string]any {
	return map[string]any{"fileScanner": map[string]any{
		"enabled":        true,
		"existingSecret": appsSecret,
		"secretKeys": map[string]any{
			"url":        KeyFileScannerURL,
			"issuer":     KeyFileScannerIssuer,
			"webhookUrl": KeyFileScannerWebhookURL,
			"privateKey": KeyFileScannerPrivateKey,
		},
	}}
}

// BackendHosts are the names of the backend Service of an app inside the cluster, which
// Django must allow so that the scanner can post its verdicts to the webhook.
func BackendHosts(fullname, namespace string) []string {
	svc := fullname + "-backend"
	return []string{svc, svc + "." + namespace + ".svc", svc + "." + namespace + ".svc.cluster.local"}
}

// BackendURL is the origin of the backend Service of an app inside the cluster, the
// webhook URL that the scanner posts to.
func BackendURL(fullname, namespace string) string {
	return "http://" + fullname + "-backend." + namespace + ".svc"
}
