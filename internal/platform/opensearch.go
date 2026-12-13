/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"fmt"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/infra"
)

// OpenSearchAccessMissing tells why OpenSearch pods cannot run in a namespace of
// OpenShift, or "" when they can. The OpenSearch image needs UID 1000, which only the SCC
// lsn-opensearch allows: the baseline creates, in each namespace that runs OpenSearch, the
// ServiceAccount opensearch and a Role and RoleBinding that grant it the use of that SCC
// (lsn-startx-context ADR-0020). The operator creates neither: it checks the
// ServiceAccount, and asks the API server whether it may use the SCC.
func OpenSearchAccessMissing(ctx context.Context, c client.Client, namespace string) (string, error) {
	sa := &corev1.ServiceAccount{}
	err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: infra.OpenSearchServiceAccount}, sa)
	switch {
	case apierrors.IsNotFound(err):
		return missingAccess(namespace, "the ServiceAccount "+infra.OpenSearchServiceAccount+" does not exist"), nil
	case err != nil:
		return "", err
	}
	user := "system:serviceaccount:" + namespace + ":" + infra.OpenSearchServiceAccount
	// A LocalSubjectAccessReview: the operator may ask only about the namespace it is enrolled in (ADR-0028).
	review := &authorizationv1.LocalSubjectAccessReview{ObjectMeta: metav1.ObjectMeta{Namespace: namespace},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user,
			Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + namespace, "system:authenticated"},
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace, Verb: "use", Group: "security.openshift.io",
				Resource: "securitycontextconstraints", Name: infra.OpenSearchSCC,
			},
		}}
	if err := c.Create(ctx, review); err != nil {
		return "", fmt.Errorf("ask whether %s may use the SCC %s: %w", user, infra.OpenSearchSCC, err)
	}
	if !review.Status.Allowed {
		return missingAccess(namespace, "the ServiceAccount "+infra.OpenSearchServiceAccount+" may not use the SCC "+
			infra.OpenSearchSCC), nil
	}
	return "", nil
}

func missingAccess(namespace, why string) string {
	return fmt.Sprintf("opensearch: %s in the namespace %s: create it with a Role that grants use on "+
		"securitycontextconstraints/%s and a RoleBinding to it (the OpenShift baseline of lsn-startx-context ADR-0020)",
		why, namespace, infra.OpenSearchSCC)
}
