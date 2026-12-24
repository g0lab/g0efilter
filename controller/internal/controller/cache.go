package controller

import (
	"strings"

	"github.com/g0lab/g0efilter/controller/internal/webhook"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// CacheOptions keeps the manager's memory in step with the policies rather than the
// cluster: it caches every Pod and ConfigMap, but only the parts the controller reads.
func CacheOptions() cache.Options {
	return cache.Options{
		DefaultTransform: cache.TransformStripManagedFields(),
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Pod{}:       {Transform: trimPod},
			&corev1.ConfigMap{}: {Transform: trimConfigMap},
		},
	}
}

// trimPod keeps what selectedPodState and podIsCurrent read.
func trimPod(object any) (any, error) {
	pod, ok := object.(*corev1.Pod)
	if !ok {
		return object, nil
	}

	trimmed := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: pod.Name, Namespace: pod.Namespace, UID: pod.UID, ResourceVersion: pod.ResourceVersion,
			Labels: pod.Labels,
		},
		Status: corev1.PodStatus{Phase: pod.Status.Phase},
	}

	for _, name := range []string{webhook.InjectedAnnotation, webhook.StartupRevisionAnnotation} {
		value, found := pod.Annotations[name]
		if found {
			metav1.SetMetaDataAnnotation(&trimmed.ObjectMeta, name, value)
		}
	}

	for _, status := range pod.Status.InitContainerStatuses {
		if status.Name == webhook.ContainerName {
			trimmed.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: status.Name, Ready: status.Ready}}
		}
	}

	return trimmed, nil
}

// trimConfigMap drops the data of ConfigMaps no policy can render into. By name, not
// label: one whose label was removed still has to be found and repaired.
func trimConfigMap(object any) (any, error) {
	configMap, ok := object.(*corev1.ConfigMap)
	if !ok {
		return object, nil
	}

	configMap.ManagedFields = nil

	if !strings.HasPrefix(configMap.Name, configMapPrefix) {
		configMap.Annotations = nil
		configMap.Data = nil
		configMap.BinaryData = nil
	}

	return configMap, nil
}
