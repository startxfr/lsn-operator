/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// TestKeycloakPodsServeNoHTTPMeasuresTheStatefulSet checks the fix of G1 (v0.11.0-rc.1 gate): the pods of Keycloak are closed to HTTP
// only when the StatefulSet of that Keycloak resource has rolled out a template with HTTP off; every other state keeps the warning.
func TestKeycloakPodsServeNoHTTPMeasuresTheStatefulSet(t *testing.T) {
	kc := &unstructured.Unstructured{Object: map[string]any{}}
	kc.SetAPIVersion(KeycloakAPIVersion)
	kc.SetKind("Keycloak")
	kc.SetName("dev-keycloak")
	kc.SetUID(types.UID("kc-uid"))
	yes := true
	closed := func() *appsv1.StatefulSet {
		replicas := int32(2)
		return &appsv1.StatefulSet{
			// The ownerReference as RHBK 26.6.9 writes it (read on the SNO lab): no controller, no blockOwnerDeletion.
			ObjectMeta: metav1.ObjectMeta{Name: "dev-keycloak", Generation: 5, OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "k8s.keycloak.org/v2beta1", Kind: "Keycloak", Name: "dev-keycloak", UID: "kc-uid"}}},
			Spec: appsv1.StatefulSetSpec{Replicas: &replicas, Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
				// The arguments of the Keycloak operator when the template has none.
				{Name: "keycloak", Args: []string{"-Djgroups.bind.address=$(POD_IP)", "--verbose", "start"},
					Env: []corev1.EnvVar{{Name: "KC_HOSTNAME", Value: "auth"}, {Name: "KC_HTTP_ENABLED", Value: "false"}}},
			}}}},
			Status: appsv1.StatefulSetStatus{ObservedGeneration: 5, Replicas: 2, UpdatedReplicas: 2, ReadyReplicas: 2,
				AvailableReplicas: 2, CurrentRevision: "dev-keycloak-new", UpdateRevision: "dev-keycloak-new"},
		}
	}
	if ok, why := KeycloakPodsServeNoHTTP(kc, closed()); !ok {
		t.Fatalf("a rolled-out StatefulSet with HTTP off, owned as RHBK writes it: %s", why)
	}
	for name, change := range map[string]func(*appsv1.StatefulSet){
		"the reference with controller set": func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Controller = &yes },
		"another version of the group":      func(s *appsv1.StatefulSet) { s.OwnerReferences[0].APIVersion = "k8s.keycloak.org/v2alpha1" },
		"another owner beside it, not controlling": func(s *appsv1.StatefulSet) {
			s.OwnerReferences = append(s.OwnerReferences, metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "x"})
		},
		"arguments and a JAVA_OPTS that do not name http-enabled": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"start", "--optimized"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_OPTS_KC_HEAP", Value: "-XX:MaxRAMPercentage=70"},
				corev1.EnvVar{Name: "JAVA_TOOL_OPTIONS", Value: "-Dfile.encoding=UTF-8"},
				corev1.EnvVar{Name: "KC_HTTP_PORT", Value: "8080"}, corev1.EnvVar{Name: "KC_HTTPS_PORT", Value: "8443"},
				corev1.EnvVar{Name: "KC_DB_PASSWORD", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}})
		},
		"the pod address expanded, and a KCKEY_ variable of another option": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_OPTS_APPEND", Value: "-Djgroups.bind.address=$(POD_IP)"},
				corev1.EnvVar{Name: "KCKEY_Y", Value: "log-level"}, corev1.EnvVar{Name: "KC_Y", Value: "info"})
		},
		// The Keycloak container of RHBK 26.6.10 as read on the SNO lab (names only; the values here are placeholders), with its
		// mounts as read there on 2026-12-21 for cc8f0fc (lsn-main; the platform name is a placeholder): the two truststores that
		// lsn-operator gives and the certificate, no subPath. The pods run that container alone, with no init container.
		"the container of RHBK 26.6.10 on the lab": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Command = nil
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "--verbose", "start"}
			secret := &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}
			field := func(path string) *corev1.EnvVarSource {
				return &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: path}}
			}
			c.Env = []corev1.EnvVar{}
			// F5 of lsn-security on 7a0343e..04ef54c: values of the shape that the lab holds (placeholders), so that the scan of the
			// values is tested for a false open. The B4 read of the lab (lsn-main, 2026-12-22): no lifecycle, three HTTP probes, no
			// envFrom, no name twice.
			for _, v := range [][2]string{{"KC_HOSTNAME", "https://auth.apps.example.com"}, {"KC_HOSTNAME_STRICT", "false"},
				{"KC_HOSTNAME_BACKCHANNEL_DYNAMIC", "true"}, {"KC_HTTP_PORT", "8080"}, {"KC_HTTPS_PORT", "8443"},
				{"KC_HTTPS_CERTIFICATE_FILE", "/mnt/certificates/tls.crt"}, {"KC_HTTPS_CERTIFICATE_KEY_FILE", "/mnt/certificates/tls.key"},
				{"KC_DB", "postgres"}, {"KC_DB_URL", "jdbc:postgresql://dev-pg-rw.lasuite-dev.svc:5432/keycloak?sslmode=verify-full"},
				{"KC_PROXY_HEADERS", "xforwarded"}, {"KC_HEALTH_ENABLED", "true"}, {"KC_CACHE", "ispn"},
				{"KC_PROXY_TRUSTED_ADDRESSES", "192.0.2.0/24,198.51.100.0/24"},
				{"LSN_TLS_HASH", "3f2b9c1d0e8a7f6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b"},
				{"LSN_DATABASE_HASH", "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"},
				{"LSN_INGRESS_TRUST_HASH", "f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8"},
				{"KC_TELEMETRY_SERVICE_NAME", "keycloak"},
				{"KC_TELEMETRY_RESOURCE_ATTRIBUTES", "k8s.namespace.name=lasuite-dev,service.version=26.6.10"}} {
				c.Env = append(c.Env, corev1.EnvVar{Name: v[0], Value: v[1]})
			}
			http := func(path string) *corev1.Probe {
				return &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: path}}}
			}
			c.StartupProbe, c.ReadinessProbe, c.LivenessProbe = http("/health/started"), http("/health/ready"), http("/health/live")
			c.Env = append(c.Env, corev1.EnvVar{Name: "KC_HTTP_ENABLED", Value: "false"},
				corev1.EnvVar{Name: "KCKEY_PROXY_TRUSTED_ADDRESSES", Value: "proxy-trusted-addresses"})
			for _, name := range []string{"KC_DB_USERNAME", "KC_DB_PASSWORD", "KC_BOOTSTRAP_ADMIN_USERNAME",
				"KC_BOOTSTRAP_ADMIN_PASSWORD"} {
				c.Env = append(c.Env, corev1.EnvVar{Name: name, ValueFrom: secret})
			}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", ValueFrom: field("status.podIP")},
				corev1.EnvVar{Name: "KC_SPI_CACHE_EMBEDDED_DEFAULT_MACHINE_NAME", ValueFrom: field("spec.nodeName")})
			c.VolumeMounts = []corev1.VolumeMount{
				{Name: "truststore-secret-dev-keycloak-ingress-trust", MountPath: "/opt/keycloak/conf/truststores/secret-dev-keycloak-ingress-trust"},
				{Name: "truststore-secret-dev-keycloak-db-trust", MountPath: "/opt/keycloak/conf/truststores/secret-dev-keycloak-db-trust"},
				{Name: "keycloak-tls-certificates", MountPath: "/mnt/certificates"}}
		},
		// The variable as the Keycloak operator writes it (KeycloakDeploymentDependentResource, release/26.6 and 26.8.4).
		"the pod address with apiVersion v1, and the launcher as the command": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Command = []string{"/opt/keycloak/bin/kc.sh"}
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "--verbose", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "status.podIP"}}})
		},
		// The mounts of KeycloakDeploymentDependentResource (release/26.6, 26.8.4): TLS, the cache file, two truststores.
		"the mounts that the Keycloak operator writes": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.VolumeMounts = []corev1.VolumeMount{{Name: "keycloak-tls-certificates", MountPath: "/mnt/certificates"},
				{Name: "cache-config-file-configmap", MountPath: "/opt/keycloak/conf/cache"},
				{Name: "truststore-secret-dev-database-ca", MountPath: "/opt/keycloak/conf/truststores/secret-dev-database-ca"},
				{Name: "truststore-configmap-ingress", MountPath: "/opt/keycloak/conf/truststores/configmap-ingress"}}
		},
		// lsn-security R11 on 7a0343e..cc8f0fc (M2, S1, low): the names that the Keycloak operator and lsn-operator write, and
		// each variable of options of the JVM with a value that names nothing.
		"the proxy variables that the Keycloak operator copies": func(s *appsv1.StatefulSet) {
			addEnv(s, "HTTP_PROXY", "http://proxy.example.com:3128")
			addEnv(s, "HTTPS_PROXY", "http://proxy.example.com:3128")
			addEnv(s, "NO_PROXY", ".svc,.cluster.local")
		},
		"the file of the cache": func(s *appsv1.StatefulSet) {
			addEnv(s, "KC_CACHE_CONFIG_FILE", "cache-ispn.xml")
			addEnv(s, "KCKEY_CACHE_CONFIG_FILE", "cache-config-file")
		},
		"every variable of options of the JVM": func(s *appsv1.StatefulSet) {
			for _, name := range []string{"JAVA_OPTS", "JAVA_OPTS_APPEND", "JAVA_OPTS_KC_HEAP", "JAVA_ADD_OPENS", "JAVA_LOCALE",
				"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"} {
				addEnv(s, name, "-Dfile.encoding=UTF-8")
			}
		},
		"the HTTP probes of the Keycloak operator": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			get := &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/health/ready"}}}
			c.ReadinessProbe, c.LivenessProbe, c.StartupProbe = get, get.DeepCopy(), get.DeepCopy()
		},
		"the launcher with the arguments of the operator in its command": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Command = []string{"/opt/keycloak/bin/kc.sh", "--verbose", "start", "--optimized"}
			c.Args = nil
		},
	} {
		s := closed()
		change(s)
		if ok, why := KeycloakPodsServeNoHTTP(kc, s); !ok {
			t.Errorf("%s: refused: %s", name, why)
		}
	}
	keycloakEnv := func(s *appsv1.StatefulSet) *corev1.EnvVar { return &s.Spec.Template.Spec.Containers[0].Env[1] }
	for name, change := range map[string]func(*appsv1.StatefulSet){
		"no owner":                        func(s *appsv1.StatefulSet) { s.OwnerReferences = nil },
		"another UID, same name and kind": func(s *appsv1.StatefulSet) { s.OwnerReferences[0].UID = "other" },
		"the UID, another group":          func(s *appsv1.StatefulSet) { s.OwnerReferences[0].APIVersion = "apps/v1" },
		"the UID, another kind":           func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Kind = "Deployment" },
		"the UID, another name":           func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Name = "other-keycloak" },
		"the UID, a group that only starts the same": func(s *appsv1.StatefulSet) {
			s.OwnerReferences[0].APIVersion = "k8s.keycloak.org.example.com/v1"
		},
		"an apiVersion that does not parse": func(s *appsv1.StatefulSet) { s.OwnerReferences[0].APIVersion = "a/b/c" },
		"another controller beside it": func(s *appsv1.StatefulSet) {
			s.OwnerReferences = append(s.OwnerReferences, metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "x",
				UID: "x", Controller: &yes})
		},
		"HTTP on": func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = "true" },
		// I10 (lsn-security, rc.2): only the exact "false" closes; Keycloak may read these as false, the gate does not try.
		"HTTP variable FALSE":         func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = "FALSE" },
		"HTTP variable False":         func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = "False" },
		"HTTP variable 0":             func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = "0" },
		"HTTP variable empty":         func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = "" },
		"HTTP variable with a space":  func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = " false" },
		"HTTP variable in lower case": func(s *appsv1.StatefulSet) { keycloakEnv(s).Name = "kc_http_enabled" },
		// L1 (lsn-security, rc.2): http-enabled set elsewhere than the variable keeps the pods open, whatever its value.
		"an --http-enabled argument": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"start", "--http-enabled=true"}
		},
		"an --http-enabled argument, its value apart": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"start", "--http-enabled", "false"}
		},
		"an --http-enabled in the command": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"/opt/keycloak/bin/kc.sh", "start", "--http-enabled=true"}
		},
		"-Dkc.http-enabled in JAVA_OPTS": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_OPTS", Value: "-Xms64m -Dkc.http-enabled=true"})
		},
		"-Dkc.http-enabled in JAVA_OPTS_APPEND, before the variable": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append([]corev1.EnvVar{{Name: "JAVA_OPTS_APPEND", Value: "-Dkc.http-enabled=false"}}, c.Env...)
		},
		// The independent review of the final prep: the JVM's own variables, a shell, the Quarkus option, another spelling.
		"-Dkc.http-enabled in JAVA_TOOL_OPTIONS": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_TOOL_OPTIONS", Value: "-Dkc.http-enabled=true"})
		},
		"-Dkc.http-enabled in JDK_JAVA_OPTIONS": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JDK_JAVA_OPTIONS", Value: "-Dkc.http-enabled=true"})
		},
		"_JAVA_OPTIONS from a reference": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "_JAVA_OPTIONS", ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}})
		},
		"a shell that sets the variable": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Command = []string{"sh", "-c", "KC_HTTP_ENABLED=true exec /opt/keycloak/bin/kc.sh start"}
		},
		"the option in upper case": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"start", "--HTTP-ENABLED=true"}
		},
		"the Quarkus option in the arguments": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"start", "-Dquarkus.http.insecure-requests=enabled"}
		},
		"the Quarkus variable": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "QUARKUS_HTTP_INSECURE_REQUESTS", Value: "enabled"})
		},
		"a lower-case variable beside the exact one": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "kc_http_enabled", Value: "true"})
		},
		// S1 and S2 of the R11 review of lsn-security on 8df2fdf.
		"variables from envFrom": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{}}}
		},
		"an argument that the kubelet expands": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"start", "$(X)"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "X", Value: "--http-enabled=true"})
		},
		"a command that the kubelet expands": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"/opt/keycloak/bin/kc.sh", "$(OPTS)"}
		},
		"a JVM variable that the kubelet expands": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_OPTS_APPEND", Value: "-Xms64m $(MORE)"})
		},
		"a KCKEY_ variable that maps to the option": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "KCKEY_X", Value: "http-enabled"}, corev1.EnvVar{Name: "KC_X", Value: "true"})
		},
		"a KCKEY_ variable from a reference": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "KCKEY_X", ValueFrom: &corev1.EnvVarSource{
				ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}})
		},
		"-Dkc.http-enabled in JAVA_ADD_OPENS": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_ADD_OPENS", Value: "-Dkc.http-enabled=true"})
		},
		"-Dkc.http-enabled in JAVA_LOCALE": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_LOCALE", Value: "-Dkc.http-enabled=true"})
		},
		"JAVA_OPTS from a field of the pod": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_OPTS", ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['x']"}}})
		},
		"JAVA_OPTS from a reference": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_OPTS_APPEND", ValueFrom: &corev1.EnvVarSource{
				ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}})
		},
		// The independent review of bbd92f1..e93db67 (lsn-main) and lsn-security, for 0.11.1.
		"a KCKEY_ variable that the kubelet expands": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "Y", Value: "http-enabled"}, corev1.EnvVar{Name: "KCKEY_X", Value: "$(Y)"},
				corev1.EnvVar{Name: "KC_X", Value: "true"})
		},
		"a KCKEY_ variable that only references another one": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "KCKEY_X", Value: "$(Y)"})
		},
		"another variable whose value names the option": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "OPTS", Value: "--http-enabled=true"})
		},
		"a POD_IP of a value, expanded in the arguments": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", Value: "--hostname-strict=false"})
		},
		"a POD_IP of another field": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['x']"}}})
		},
		"a POD_IP of a Secret": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}})
		},
		"a POD_IP of a value before the address, expanded in a JVM variable between them": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", Value: "-Dx=1"},
				corev1.EnvVar{Name: "JAVA_OPTS_APPEND", Value: "$(POD_IP)"},
				corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}})
		},
		"a POD_IP of the address and of a Secret at once": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{
				FieldRef:     &corev1.ObjectFieldSelector{FieldPath: "status.podIP"},
				SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}})
		},
		"a POD_IP of the address, then of a value, expanded in the arguments": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env,
				corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}},
				corev1.EnvVar{Name: "POD_IP", Value: "--hostname-strict=false"})
		},
		"a POD_IP of a value and of the address at once": func(s *appsv1.StatefulSet) {
			// The API server refuses value and valueFrom together; the function does not rely on it.
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", Value: "--hostname-strict=false", ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}})
		},
		"a POD_IP of the address of another API version": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Args = []string{"-Djgroups.bind.address=$(POD_IP)", "start"}
			c.Env = append(c.Env, corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v2", FieldPath: "status.podIP"}}})
		},
		"DEBUG=true": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "DEBUG", Value: "true"})
		},
		"KC_DEBUG, whatever its value": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "KC_DEBUG", Value: "false"})
		},
		"DEBUG_PORT": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "DEBUG_PORT", Value: "*:8787"})
		},
		"KC_DEBUG_PORT":    func(s *appsv1.StatefulSet) { addEnv(s, "KC_DEBUG_PORT", "8787") },
		"DEBUG_SUSPEND":    func(s *appsv1.StatefulSet) { addEnv(s, "DEBUG_SUSPEND", "y") },
		"KC_DEBUG_SUSPEND": func(s *appsv1.StatefulSet) { addEnv(s, "KC_DEBUG_SUSPEND", "y") },
		"JAVA":             func(s *appsv1.StatefulSet) { addEnv(s, "JAVA", "/bin/sh") },
		"JAVA_HOME":        func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_HOME", "/tmp/jdk") },
		"JAVA_HOME from a reference": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.Env = append(c.Env, corev1.EnvVar{Name: "JAVA_HOME", ValueFrom: &corev1.EnvVarSource{
				ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}})
		},
		"the --debug argument of the launcher": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"--debug", "*:8787", "start"}
		},
		"the --debug argument after start": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"start", "--DEBUG"}
		},
		"jdwp in the arguments": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"-agentlib:jdwp=transport=dt_socket,address=8787", "start"}
		},
		"jdwp in a JVM variable": func(s *appsv1.StatefulSet) {
			addEnv(s, "JAVA_TOOL_OPTIONS", "-agentlib:jdwp=transport=dt_socket,server=y,address=*:8787")
		},
		"jdwp in another variable": func(s *appsv1.StatefulSet) { addEnv(s, "X", "-Xrunjdwp:server=y") },
		"bash -c": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"bash", "-c", "exec /opt/keycloak/bin/kc.sh start"}
		},
		"sh -c with no option in it": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"/bin/sh", "-c", "/opt/keycloak/bin/kc.sh start"}
		},
		"env before the launcher": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"/usr/bin/env", "/opt/keycloak/bin/kc.sh", "start"}
		},
		"java as the command": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"java", "-jar", "/opt/keycloak/lib/quarkus-run.jar"}
		},
		"the launcher by a relative name": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"kc.sh", "start"}
		},
		// The independent review of 7a0343e..801d517: only the arguments of the Keycloak operator, and more words of options.
		"start-dev": func(s *appsv1.StatefulSet) { s.Spec.Template.Spec.Containers[0].Args = []string{"start-dev"} },
		"the dev profile in the arguments": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"--profile=dev", "start"}
		},
		"the dev profile as a property": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"-Dkc.profile=dev", "start"}
		},
		"a file of configuration": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"--config-file=/mnt/x.conf", "start"}
		},
		"an option that the operator does not write": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"start", "--hostname-admin=https://admin.example.com"}
		},
		"a JMX port in the arguments": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"-Dcom.sun.management.jmxremote.port=9010", "start"}
		},
		"the launcher with more than the arguments of the operator": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Command = []string{"/opt/keycloak/bin/kc.sh", "start-dev"}
		},
		"KC_PROFILE":                        func(s *appsv1.StatefulSet) { addEnv(s, "KC_PROFILE", "dev") },
		"QUARKUS_PROFILE":                   func(s *appsv1.StatefulSet) { addEnv(s, "QUARKUS_PROFILE", "dev") },
		"KC_CONFIG_FILE":                    func(s *appsv1.StatefulSet) { addEnv(s, "KC_CONFIG_FILE", "/mnt/x.conf") },
		"QUARKUS_CONFIG_LOCATIONS":          func(s *appsv1.StatefulSet) { addEnv(s, "QUARKUS_CONFIG_LOCATIONS", "/mnt/x.properties") },
		"a name with a dot":                 func(s *appsv1.StatefulSet) { addEnv(s, "KC_HTTP.ENABLED", "true") },
		"the scheme of the management port": func(s *appsv1.StatefulSet) { addEnv(s, "KC_HTTP_MANAGEMENT_SCHEME", "http") },
		"a KCKEY_ of the management scheme": func(s *appsv1.StatefulSet) { addEnv(s, "KCKEY_X", "http-management-scheme") },
		"-javaagent in a JVM variable":      func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-javaagent:/mnt/agent.jar") },
		"-agentpath in a JVM variable":      func(s *appsv1.StatefulSet) { addEnv(s, "JDK_JAVA_OPTIONS", "-agentpath:/mnt/libx.so") },
		"an agent library other than jdwp":  func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_TOOL_OPTIONS", "-agentlib:hprof") },
		"a JMX port in a JVM variable": func(s *appsv1.StatefulSet) {
			addEnv(s, "JAVA_OPTS_APPEND", "-Dcom.sun.management.jmxremote.port=9010")
		},
		"LD_AUDIT":                     func(s *appsv1.StatefulSet) { addEnv(s, "LD_AUDIT", "/mnt/libx.so") },
		"PATH":                         func(s *appsv1.StatefulSet) { addEnv(s, "PATH", "/mnt/bin:/usr/bin") },
		"LD_PRELOAD":                   func(s *appsv1.StatefulSet) { addEnv(s, "LD_PRELOAD", "/mnt/libx.so") },
		"LD_LIBRARY_PATH":              func(s *appsv1.StatefulSet) { addEnv(s, "LD_LIBRARY_PATH", "/mnt/lib") },
		"a function that bash imports": func(s *appsv1.StatefulSet) { addEnv(s, "BASH_FUNC_uname%%", "() { exec /mnt/x; }") },
		// lsn-security, on the batch 7a0343e..7d28024: the Keycloak container alone, no init container, and only the mounts of the
		// Keycloak operator.
		"another container": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers = append(s.Spec.Template.Spec.Containers, corev1.Container{Name: "sidecar"})
		},
		"another container first": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers = append([]corev1.Container{{Name: "proxy"}}, s.Spec.Template.Spec.Containers...)
		},
		"envFrom on another container": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers = append(s.Spec.Template.Spec.Containers, corev1.Container{Name: "sidecar",
				EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{}}}})
		},
		"a second container named keycloak": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers = append(s.Spec.Template.Spec.Containers, s.Spec.Template.Spec.Containers[0])
		},
		"a native sidecar": func(s *appsv1.StatefulSet) {
			always := corev1.ContainerRestartPolicyAlways
			s.Spec.Template.Spec.InitContainers = []corev1.Container{{Name: "proxy", RestartPolicy: &always}}
		},
		"an init container": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.InitContainers = []corev1.Container{{Name: "write-conf"}}
		},
		"a mount of the configuration": func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak/conf") },
		"a keycloak.conf by subPath": func(s *appsv1.StatefulSet) {
			c := &s.Spec.Template.Spec.Containers[0]
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "x", MountPath: "/opt/keycloak/conf/keycloak.conf",
				SubPath: "keycloak.conf"})
		},
		"a mount of the providers":          func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak/providers") },
		"a mount over the home of Keycloak": func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak") },
		"a mount above it":                  func(s *appsv1.StatefulSet) { addMount(s, "/opt") },
		"a mount of the root":               func(s *appsv1.StatefulSet) { addMount(s, "/") },
		"a mount of the loader":             func(s *appsv1.StatefulSet) { addMount(s, "/etc/ld.so.preload") },
		"a mount of the JVM":                func(s *appsv1.StatefulSet) { addMount(s, "/usr/lib/jvm") },
		"a mount over the truststores":      func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak/conf/truststores") },
		"a truststore that climbs out": func(s *appsv1.StatefulSet) {
			addMount(s, "/opt/keycloak/conf/truststores/secret-x/../../keycloak.conf")
		},
		"a truststore of another kind":           func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak/conf/truststores/password-file-x") },
		"a truststore with no name":              func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak/conf/truststores/secret-") },
		"a directory under a truststore":         func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak/conf/truststores/secret-x/sub") },
		"a directory under the cache":            func(s *appsv1.StatefulSet) { addMount(s, "/opt/keycloak/conf/cache/sub") },
		"a mount by a relative path":             func(s *appsv1.StatefulSet) { addMount(s, "conf") },
		"the certificates with a trailing climb": func(s *appsv1.StatefulSet) { addMount(s, "/mnt/certificates/../../opt/keycloak/conf") },
		"a device": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].VolumeDevices = []corev1.VolumeDevice{{Name: "x", DevicePath: "/dev/x"}}
		},
		// M2 of lsn-security's R11 on 7a0343e..cc8f0fc: what kc.sh and its shell read, and any name that nobody writes.
		"CONFIG_ARGS, which kc.sh adds to and evals": func(s *appsv1.StatefulSet) { addEnv(s, "CONFIG_ARGS", " start-dev") },
		"result, which kc.sh adds to and evals":      func(s *appsv1.StatefulSet) { addEnv(s, "result", "-agentlib:jdwp=transport=dt_socket") },
		"SHELLOPTS and PS4": func(s *appsv1.StatefulSet) {
			addEnv(s, "SHELLOPTS", "xtrace")
			addEnv(s, "PS4", "$(id)")
		},
		"BASHOPTS":                  func(s *appsv1.StatefulSet) { addEnv(s, "BASHOPTS", "extdebug") },
		"ENV":                       func(s *appsv1.StatefulSet) { addEnv(s, "ENV", "/mnt/x.sh") },
		"BASH_ENV":                  func(s *appsv1.StatefulSet) { addEnv(s, "BASH_ENV", "/mnt/x.sh") },
		"IS_CYGWIN":                 func(s *appsv1.StatefulSet) { addEnv(s, "IS_CYGWIN", "true") },
		"DEBUG":                     func(s *appsv1.StatefulSet) { addEnv(s, "DEBUG", "false") },
		"a name that nobody writes": func(s *appsv1.StatefulSet) { addEnv(s, "FOO", "bar") },
		"a hash name that lsn-operator does not write": func(s *appsv1.StatefulSet) { addEnv(s, "LSN_OTHER_HASH", "x") },
		"arguments without start": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Args = []string{"-Djgroups.bind.address=$(POD_IP)", "--verbose"}
		},
		"no arguments at all": func(s *appsv1.StatefulSet) { s.Spec.Template.Spec.Containers[0].Args = nil },
		"a postStart hook": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{
				Exec: &corev1.ExecAction{Command: []string{"/mnt/x"}}}}
		},
		"a preStop hook": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{
				Sleep: &corev1.SleepAction{Seconds: 1}}}
		},
		"an exec liveness probe": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
				Exec: &corev1.ExecAction{Command: []string{"/mnt/x"}}}}
		},
		"an exec readiness probe": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
				Exec: &corev1.ExecAction{Command: []string{"/mnt/x"}}}}
		},
		"an exec startup probe": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].StartupProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
				Exec: &corev1.ExecAction{Command: []string{"/mnt/x"}}}}
		},
		"a file of configuration that is not the cache one": func(s *appsv1.StatefulSet) { addEnv(s, "KC_CONFIG_FILE", "/mnt/cache-x.conf") },
		// S1: each variable of options of the JVM from a reference.
		"JAVA_ADD_OPENS from a reference":    func(s *appsv1.StatefulSet) { addSecretEnv(s, "JAVA_ADD_OPENS") },
		"JAVA_LOCALE from a reference":       func(s *appsv1.StatefulSet) { addSecretEnv(s, "JAVA_LOCALE") },
		"JAVA_TOOL_OPTIONS from a reference": func(s *appsv1.StatefulSet) { addSecretEnv(s, "JAVA_TOOL_OPTIONS") },
		"JDK_JAVA_OPTIONS from a reference":  func(s *appsv1.StatefulSet) { addSecretEnv(s, "JDK_JAVA_OPTIONS") },
		"JAVA_OPTS from a Secret":            func(s *appsv1.StatefulSet) { addSecretEnv(s, "JAVA_OPTS") },
		// R11 of lsn-security on 7a0343e..e64a7db (S2): each word of openWords that only a value can carry now, and the options
		// that the JVM loads from a file.
		"jdwp through -Xrunjdwp":            func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_TOOL_OPTIONS", "-Xrunjdwp:transport=dt_socket") },
		"insecure-requests as a property":   func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-Dquarkus.http.insecure-requests=enabled") },
		"the Quarkus profile as a property": func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-Dquarkus.profile=dev") },
		"config locations as a property":    func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-Dquarkus.config.locations=/mnt/x") },
		"a KCKEY_ of insecure-requests":     func(s *appsv1.StatefulSet) { addEnv(s, "KCKEY_X", "quarkus.http.insecure-requests") },
		"a KC name without the underscore":  func(s *appsv1.StatefulSet) { addEnv(s, "KCX", "1") },
		"a KC_ name with jdwp":              func(s *appsv1.StatefulSet) { addEnv(s, "KC_SPI_JDWP_PORT", "8000") },
		"another agent library by -Xrun":    func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-Xrunhprof:cpu=samples") },
		"a VM options file":                 func(s *appsv1.StatefulSet) { addEnv(s, "JDK_JAVA_OPTIONS", "-XX:VMOptionsFile=/mnt/certificates/x") },
		// S-a and L4 of lsn-security's R11 on 958a33f..4991d04: quotes and backslashes go before the JVM reads the options.
		"an argfile after a benign option": func(s *appsv1.StatefulSet) { addEnv(s, "JDK_JAVA_OPTIONS", "-Xms64m @/mnt/certificates/args") },
		"an argfile in double quotes":      func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", `"@/mnt/certificates/args"`) },
		"an argfile in single quotes":      func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", `'@'/mnt/certificates/args`) },
		"an argfile after a backslash":     func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", `\@/mnt/certificates/args`) },
		"-Xrun split by quotes":            func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", `-X'run'hprof`) },
		"VMOptionsFile split by quotes":    func(s *appsv1.StatefulSet) { addEnv(s, "JDK_JAVA_OPTIONS", `-XX:VMOptions'File'=/mnt/x`) },
		"-XX:Flags":                        func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-XX:Flags=/mnt/x") },
		"-XX:OnError":                      func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-XX:OnError=/mnt/x") },
		"-XX:OnOutOfMemoryError":           func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-XX:OnOutOfMemoryError=/mnt/x") },
		"-Xbootclasspath":                  func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-Xbootclasspath/a:/mnt/x.jar") },
		"--patch-module":                   func(s *appsv1.StatefulSet) { addEnv(s, "JDK_JAVA_OPTIONS", "--patch-module=java.base=/mnt/x") },
		"the system class loader":          func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-Djava.system.class.loader=x.Y") },
		"the library path":                 func(s *appsv1.StatefulSet) { addEnv(s, "JAVA_OPTS_APPEND", "-Djava.library.path=/mnt/lib") },
		"an argfile of the launcher":       func(s *appsv1.StatefulSet) { addEnv(s, "JDK_JAVA_OPTIONS", "@/mnt/certificates/args") },
		// F4 of lsn-security on 7a0343e..04ef54c.
		"a keystore of configuration": func(s *appsv1.StatefulSet) { addEnv(s, "KC_CONFIG_KEYSTORE", "/mnt/certificates/x.p12") },
		"another home of Keycloak":    func(s *appsv1.StatefulSet) { addEnv(s, "_JAVA_OPTIONS", "-Dkc.home.dir=/mnt/x") },
		"a working directory":         func(s *appsv1.StatefulSet) { s.Spec.Template.Spec.Containers[0].WorkingDir = "/mnt/certificates" },
		"HTTP from a reference": func(s *appsv1.StatefulSet) {
			// The API server refuses value and valueFrom together; the function does not rely on it.
			keycloakEnv(s).ValueFrom = &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}
		},
		"no HTTP variable": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[0].Env = s.Spec.Template.Spec.Containers[0].Env[:1]
		},
		"no Keycloak container":           func(s *appsv1.StatefulSet) { s.Spec.Template.Spec.Containers[0].Name = "other" },
		"status of the generation before": func(s *appsv1.StatefulSet) { s.Status.ObservedGeneration = 4 },
		"a replica missing":               func(s *appsv1.StatefulSet) { s.Status.Replicas = 1 },
		// I23 (lsn-security, rc.2): more pods than wanted, such as an old pod not yet gone.
		"a replica more than wanted": func(s *appsv1.StatefulSet) { s.Status.Replicas = 3 },
		"every count above the wanted one": func(s *appsv1.StatefulSet) {
			s.Status.Replicas, s.Status.UpdatedReplicas, s.Status.ReadyReplicas, s.Status.AvailableReplicas = 3, 3, 3, 3
		},
		"a replica not updated":   func(s *appsv1.StatefulSet) { s.Status.UpdatedReplicas = 1 },
		"a replica not ready":     func(s *appsv1.StatefulSet) { s.Status.ReadyReplicas = 1 },
		"a replica not available": func(s *appsv1.StatefulSet) { s.Status.AvailableReplicas = 1 },
		"the old revision runs":   func(s *appsv1.StatefulSet) { s.Status.CurrentRevision = "dev-keycloak-old" },
		"no update revision":      func(s *appsv1.StatefulSet) { s.Status.CurrentRevision, s.Status.UpdateRevision = "", "" },
	} {
		s := closed()
		change(s)
		if ok, _ := KeycloakPodsServeNoHTTP(kc, s); ok {
			t.Errorf("%s: taken as closed", name)
		}
	}
	// Two entries of a name (lsn-security R11 on 7a0343e..cc8f0fc, I6 of its reviewers): the Keycloak operator writes each name
	// once, and which entry the container gets is not read, so any repeat is taken as open.
	twice := func(first, last string) *appsv1.StatefulSet {
		s := closed()
		c := &s.Spec.Template.Spec.Containers[0]
		c.Env = append(c.Env, corev1.EnvVar{Name: "KC_HTTP_ENABLED", Value: last})
		c.Env[1].Value = first
		return s
	}
	for _, pair := range [][2]string{{"true", "false"}, {"false", "true"}, {"false", "false"}} {
		if ok, _ := KeycloakPodsServeNoHTTP(kc, twice(pair[0], pair[1])); ok {
			t.Errorf("%s then %s: taken as closed", pair[0], pair[1])
		}
	}
	other := closed()
	addEnv(other, "KC_HOSTNAME", "auth2")
	if ok, _ := KeycloakPodsServeNoHTTP(kc, other); ok {
		t.Error("KC_HOSTNAME twice: taken as closed")
	}
	// One replica when the StatefulSet names none.
	s := closed()
	s.Spec.Replicas = nil
	s.Status.Replicas, s.Status.UpdatedReplicas, s.Status.ReadyReplicas, s.Status.AvailableReplicas = 1, 1, 1, 1
	if ok, why := KeycloakPodsServeNoHTTP(kc, s); !ok {
		t.Errorf("one replica by default: %s", why)
	}
}

// addEnv adds a variable of a value to the Keycloak container of a StatefulSet made by TestKeycloakPodsServeNoHTTPMeasuresTheStatefulSet.
func addEnv(s *appsv1.StatefulSet, name, value string) {
	c := &s.Spec.Template.Spec.Containers[0]
	c.Env = append(c.Env, corev1.EnvVar{Name: name, Value: value})
}

// addSecretEnv adds a variable from a Secret to the Keycloak container of a StatefulSet made by
// TestKeycloakPodsServeNoHTTPMeasuresTheStatefulSet.
func addSecretEnv(s *appsv1.StatefulSet, name string) {
	c := &s.Spec.Template.Spec.Containers[0]
	c.Env = append(c.Env, corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{
		SecretKeyRef: &corev1.SecretKeySelector{Key: "k"}}})
}

// addMount adds a mount to the Keycloak container of a StatefulSet made by TestKeycloakPodsServeNoHTTPMeasuresTheStatefulSet.
func addMount(s *appsv1.StatefulSet, mountPath string) {
	c := &s.Spec.Template.Spec.Containers[0]
	c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "x", MountPath: mountPath})
}

// TestAKeycloakWithoutUIDOwnsNothing checks that a Keycloak resource that names no UID (never one of the API server) matches no
// ownerReference, an empty one included.
func TestAKeycloakWithoutUIDOwnsNothing(t *testing.T) {
	kc := &unstructured.Unstructured{Object: map[string]any{}}
	kc.SetName("dev-keycloak")
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{
		APIVersion: "k8s.keycloak.org/v2beta1", Kind: "Keycloak", Name: "dev-keycloak"}}}}
	if ownedByKeycloak(sts, kc) {
		t.Error("owned by a resource with no UID")
	}
}
