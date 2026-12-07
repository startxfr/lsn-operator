/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// FileScannerSpec is the desired state of a FileScanner app.
type FileScannerSpec struct {
	AppSpec `json:",inline"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.spec.version`
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.status.url`
// +kubebuilder:printcolumn:name="Available",type=string,JSONPath=`.status.conditions[?(@.type=="Available")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// FileScanner deploys the file scanner used by Docs and Drive. A Suite creates it; it can also be created on its own with
// hand-written connection Secrets (ADR-0004).
type FileScanner struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   FileScannerSpec `json:"spec"`
	Status AppStatus       `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// FileScannerList contains a list of FileScanner.
type FileScannerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FileScanner `json:"items"`
}

func init() {
	SchemeBuilder.Register(&FileScanner{}, &FileScannerList{})
}
