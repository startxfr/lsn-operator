/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"

	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// externalUnreachable is what a condition says when the check of an external service of a team failed. It is the same text for
// every cause (a name that does not resolve, a refused connection, a certificate, a wrong password), so that a team that writes the
// host cannot use the status to map a network that it cannot reach: the detail, cut short, is in the log of the operator.
func externalUnreachable(ctx context.Context, component string, err error) string {
	logf.FromContext(ctx).Info("the check of an external service failed", "component", component, "error", errText(err))
	return "cannot connect to the external service (the detail is in the operator log)"
}
