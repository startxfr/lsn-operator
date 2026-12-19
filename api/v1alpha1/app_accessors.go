/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

// The app resources share AppSpec and AppStatus; these accessors let one reconciler serve
// every app kind.

// GetAppSpec returns the common spec of the app.
func (d *Docs) GetAppSpec() *AppSpec { return &d.Spec.AppSpec }

// GetAppStatus returns the status of the app.
func (d *Docs) GetAppStatus() *AppStatus { return &d.Status }

// GetAppSpec returns the common spec of the app.
func (d *Drive) GetAppSpec() *AppSpec { return &d.Spec.AppSpec }

// GetAppStatus returns the status of the app.
func (d *Drive) GetAppStatus() *AppStatus { return &d.Status }

// GetAppSpec returns the common spec of the app.
func (m *Messages) GetAppSpec() *AppSpec { return &m.Spec.AppSpec }

// GetAppStatus returns the status of the app.
func (m *Messages) GetAppStatus() *AppStatus { return &m.Status.AppStatus }

// GetAppSpec returns the common spec of the app.
func (f *FileScanner) GetAppSpec() *AppSpec { return &f.Spec.AppSpec }

// GetAppStatus returns the status of the app.
func (f *FileScanner) GetAppStatus() *AppStatus { return &f.Status }

// GetAppSpec returns the common spec of the app.
func (g *Grist) GetAppSpec() *AppSpec { return &g.Spec.AppSpec }

// GetAppStatus returns the status of the app.
func (g *Grist) GetAppStatus() *AppStatus { return &g.Status }
