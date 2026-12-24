package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strings"

	"github.com/g0lab/g0efilter/controller/api/v1alpha1"
	"github.com/g0lab/g0efilter/controller/internal/render"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

var (
	errNoSuchPolicy    = errors.New("no matching policy")
	errAmbiguousPolicy = errors.New("ambiguous policy")
	errPolicyNotReady  = errors.New("policy is not ready")
)

const (
	// InjectAnnotation set to "false" on a pod opts it out of injection.
	InjectAnnotation = "g0efilter.g0lab.com/inject"

	// PolicyAnnotation names the policy to use when several select the pod.
	PolicyAnnotation = "g0efilter.g0lab.com/policy"

	// InjectedAnnotation records the policy a pod was filtered by.
	InjectedAnnotation = "g0efilter.g0lab.com/injected-from"

	// MandatoryLabel set to "true" on a namespace makes filtering mandatory there:
	// the webhook refuses a pod it would otherwise leave unfiltered.
	MandatoryLabel = "g0efilter.g0lab.com/mandatory"
)

// Injector adds the sidecar to pods selected by an EgressPolicy in their namespace.
type Injector struct {
	Client client.Client
	// Namespaces reads uncached, so a namespace labeled a moment ago is seen.
	Namespaces client.Reader
	Decoder    admission.Decoder
	Defaults   Defaults
}

// CachedObjects are the kinds Injector reads through Client's cache.
func CachedObjects() []client.Object {
	return []client.Object{
		&v1alpha1.EgressPolicy{}, &v1alpha1.ClusterEgressPolicy{}, &corev1.Namespace{}, &corev1.ConfigMap{},
	}
}

// Handle implements the admission webhook.
func (i *Injector) Handle(ctx context.Context, req admission.Request) admission.Response {
	pod := &corev1.Pod{}

	err := i.Decoder.Decode(req, pod)
	if err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}

	if req.SubResource == "ephemeralcontainers" {
		return i.handleEphemeral(req, pod)
	}

	// The object has no namespace yet on create; the request carries it.
	namespace := req.Namespace

	skip, reason := shouldSkip(pod)
	if skip {
		return i.allowUnlessMandatory(ctx, namespace, reason)
	}

	policy, err := i.selectPolicy(ctx, namespace, pod)
	if err != nil {
		return admission.Denied(err.Error())
	}

	if policy == nil {
		return i.allowUnlessMandatory(ctx, namespace, "no EgressPolicy selects this pod")
	}

	settings, refused := i.sidecarFor(ctx, namespace, policy)
	if refused != nil {
		return *refused
	}

	revision, err := StartupRevision(policy.Spec.Sidecar, i.Defaults, configMapFor(policy), settings.enforceFloor != "")
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}

	received := pod.DeepCopy()

	err = hardenContainers(&pod.Spec)
	if err != nil {
		return admission.Denied(err.Error())
	}

	inject(pod, settings, configMapFor(policy), policy.Name)
	pod.Annotations[StartupRevisionAnnotation] = revision

	log.FromContext(ctx).Info("injected the sidecar",
		"namespace", namespace, "pod", pod.GenerateName+pod.Name, "policy", policy.Name)

	return patchResponse(req.Object.Raw, received, pod)
}

// SECURITY: patchResponse patches in only what the webhook changed. Kubernetes may be
// newer than these types, so a diff against the decoded pod would remove the fields
// they lack, and with them any restriction the pod's author set there.
func patchResponse(raw []byte, received, changed *corev1.Pod) admission.Response {
	before, err := json.Marshal(received)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}

	after, err := json.Marshal(changed)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}

	// A strategic merge matches containers by name; a JSON patch would go by index,
	// which prepending the sidecar shifts.
	changes, err := strategicpatch.CreateTwoWayMergePatch(before, after, corev1.Pod{})
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}

	patched, err := strategicpatch.StrategicMergePatch(raw, changes, corev1.Pod{})
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}

	return admission.PatchResponseFromRaw(raw, patched)
}

// SECURITY: allowUnlessMandatory admits a pod the webhook leaves unfiltered,
// unless its namespace makes filtering mandatory. There the admission policy
// checks the final pod, but cannot tell an injected sidecar from one the pod
// brought with its own policy, so the webhook refuses what it would skip.
func (i *Injector) allowUnlessMandatory(ctx context.Context, namespace, reason string) admission.Response {
	nsLabels, err := i.namespaceLabels(ctx, namespace)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}

	if !RequiresFiltering(nsLabels) {
		return admission.Allowed(reason)
	}

	return admission.Denied(fmt.Sprintf("%v: namespace %s requires filtering (%s=true), so a pod the "+
		"webhook would skip is refused: %s", errUnfilterableContainer, namespace, MandatoryLabel, reason))
}

// sidecarFor resolves the sidecar for a ready policy. Where the namespace makes
// filtering mandatory it refuses audit and sets the enforcement floor.
func (i *Injector) sidecarFor(
	ctx context.Context, namespace string, policy *v1alpha1.EgressPolicy,
) (sidecarSettings, *admission.Response) {
	err := i.policyReady(ctx, namespace, policy)
	if err != nil {
		return sidecarSettings{}, new(admission.Denied(err.Error()))
	}

	nsLabels, err := i.namespaceLabels(ctx, namespace)
	if err != nil {
		return sidecarSettings{}, new(admission.Errored(http.StatusInternalServerError, err))
	}

	err = CheckMandatoryEnforcement(nsLabels, policy.Spec.Sidecar)
	if err != nil {
		return sidecarSettings{}, new(admission.Denied(fmt.Sprintf("policy %s: %v", policy.Name, err)))
	}

	settings := resolve(policy.Spec.Sidecar, i.Defaults)
	if RequiresFiltering(nsLabels) {
		settings.enforceFloor = EnforcementBlock
	}

	return settings, nil
}

func (i *Injector) namespaceLabels(ctx context.Context, namespace string) (map[string]string, error) {
	var ns corev1.Namespace

	err := i.Namespaces.Get(ctx, client.ObjectKey{Name: namespace}, &ns)
	if err != nil {
		return nil, fmt.Errorf("read namespace %s: %w", namespace, err)
	}

	return ns.Labels, nil
}

// handleEphemeral hardens debug containers added to a filtered pod, which share its
// network namespace as much as the containers it started with.
func (i *Injector) handleEphemeral(req admission.Request, pod *corev1.Pod) admission.Response {
	if !hasSidecar(pod) {
		return admission.Allowed("the pod is not filtered")
	}

	old := &corev1.Pod{}

	if len(req.OldObject.Raw) > 0 {
		err := i.Decoder.DecodeRaw(req.OldObject, old)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
	}

	received := pod.DeepCopy()

	err := hardenEphemeralContainers(&pod.Spec, old.Spec.EphemeralContainers)
	if err != nil {
		return admission.Denied(err.Error())
	}

	return patchResponse(req.Object.Raw, received, pod)
}

func (i *Injector) policyReady(
	ctx context.Context,
	namespace string,
	policy *v1alpha1.EgressPolicy,
) error {
	if policy.Status.ObservedGeneration != policy.Generation || policy.Status.ConfigMapName == "" {
		return fmt.Errorf("%w: %s has not rendered generation %d",
			errPolicyNotReady, policy.Name, policy.Generation)
	}

	for _, condition := range policy.Status.Conditions {
		// Ready describes the rendered policy alone, so a rollout never blocks admission.
		if condition.Type != "Ready" {
			continue
		}

		if condition.Status == metav1.ConditionTrue &&
			condition.ObservedGeneration == policy.Generation {
			return i.policyBaselineCurrent(ctx, namespace, policy)
		}
	}

	return fmt.Errorf("%w: %s generation %d is not Ready", errPolicyNotReady, policy.Name, policy.Generation)
}

// policyBaselineCurrent checks rendered baseline inputs without coupling admission
// to the reconciler's document format during a rolling upgrade.
func (i *Injector) policyBaselineCurrent(
	ctx context.Context,
	namespace string,
	policy *v1alpha1.EgressPolicy,
) error {
	var ns corev1.Namespace

	err := i.Client.Get(ctx, client.ObjectKey{Name: namespace}, &ns)
	if err != nil {
		return fmt.Errorf("%w: read namespace %s: %w", errPolicyNotReady, namespace, err)
	}

	var clusters v1alpha1.ClusterEgressPolicyList

	err = i.Client.List(ctx, &clusters)
	if err != nil {
		return fmt.Errorf("%w: list cluster policies: %w", errPolicyNotReady, err)
	}

	clusterRules, revision, err := render.ClusterBaselines(ns.Labels, clusters.Items)
	if err != nil {
		return fmt.Errorf("%w: %w", errPolicyNotReady, err)
	}

	// The merged result is validated live, so the pair a raced policy edit can
	// commit never reaches a pod: the sidecar would be unable to enforce it.
	_, err = render.RulesForMode(policy.Spec.Sidecar.Mode, policy.Spec.Egress, clusterRules)
	if err != nil {
		return fmt.Errorf("%w: %w", errPolicyNotReady, err)
	}

	recorded := policy.Status.ObservedClusterRevision

	// With no baseline selecting the namespace the document is the policy spec
	// alone, already covered by Ready, so an unrecorded revision is not a gap.
	if recorded == "" && revision == render.NoBaselines() {
		return i.policyConfigMapExists(ctx, namespace, policy)
	}

	if recorded == "" {
		return fmt.Errorf("%w: %s has not recorded the cluster baselines selecting %s",
			errPolicyNotReady, policy.Name, namespace)
	}

	if recorded != revision {
		return fmt.Errorf("%w: ConfigMap %s/%s is stale: it predates the cluster baselines selecting %s",
			errPolicyNotReady, namespace, policy.Status.ConfigMapName, namespace)
	}

	return i.policyConfigMapExists(ctx, namespace, policy)
}

// policyConfigMapExists checks the pod has something to mount, and that it is the
// controller's own ConfigMap rather than one left behind under the same name.
func (i *Injector) policyConfigMapExists(
	ctx context.Context,
	namespace string,
	policy *v1alpha1.EgressPolicy,
) error {
	var configMap corev1.ConfigMap

	key := client.ObjectKey{Namespace: namespace, Name: policy.Status.ConfigMapName}

	err := i.Client.Get(ctx, key, &configMap)
	if err != nil {
		return fmt.Errorf("%w: read ConfigMap %s/%s: %w", errPolicyNotReady, namespace, key.Name, err)
	}

	owner := metav1.GetControllerOf(&configMap)
	if owner == nil || owner.Name != policy.Name || owner.UID != policy.UID {
		return fmt.Errorf("%w: ConfigMap %s/%s is not owned by %s",
			errPolicyNotReady, namespace, key.Name, policy.Name)
	}

	return nil
}

func shouldSkip(pod *corev1.Pod) (bool, string) {
	if pod.Annotations[InjectAnnotation] == "false" {
		return true, "opted out with " + InjectAnnotation
	}

	// Already filtered by a render-time sidecar; a second copy is a name clash.
	if hasSidecar(pod) {
		return true, "the pod already has a " + ContainerName + " container"
	}

	// The sidecar programs the whole network namespace, so this would filter the node.
	if pod.Spec.HostNetwork {
		return true, "host network pods are not filtered"
	}

	return false, ""
}

func hasSidecar(pod *corev1.Pod) bool {
	for _, list := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
		for _, existing := range list {
			if existing.Name == ContainerName {
				return true
			}
		}
	}

	return false
}

// selectPolicy finds the one policy that selects the pod. Several is an error, not
// a guess: each renders its own ConfigMap.
func (i *Injector) selectPolicy(
	ctx context.Context,
	namespace string,
	pod *corev1.Pod,
) (*v1alpha1.EgressPolicy, error) {
	var list v1alpha1.EgressPolicyList

	err := i.Client.List(ctx, &list, client.InNamespace(namespace))
	if err != nil {
		return nil, fmt.Errorf("list policies in %s: %w", namespace, err)
	}

	matched, err := matching(list.Items, pod)
	if err != nil {
		return nil, err
	}

	if named := pod.Annotations[PolicyAnnotation]; named != "" {
		for idx := range matched {
			if matched[idx].Name == named {
				return &matched[idx], nil
			}
		}

		return nil, fmt.Errorf("%w: %s names %q, which does not select this pod",
			errNoSuchPolicy, PolicyAnnotation, named)
	}

	switch len(matched) {
	case 0:
		return nil, nil //nolint:nilnil // no policy is not an error
	case 1:
		return &matched[0], nil
	default:
		return nil, fmt.Errorf("%w: %s; set %s to choose one",
			errAmbiguousPolicy, names(matched), PolicyAnnotation)
	}
}

func matching(policies []v1alpha1.EgressPolicy, pod *corev1.Pod) ([]v1alpha1.EgressPolicy, error) {
	matched := make([]v1alpha1.EgressPolicy, 0, len(policies))

	for _, policy := range policies {
		selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", policy.Name, err)
		}

		if selector.Matches(labels.Set(pod.Labels)) {
			matched = append(matched, policy)
		}
	}

	sort.Slice(matched, func(a, b int) bool { return matched[a].Name < matched[b].Name })

	return matched, nil
}

func names(policies []v1alpha1.EgressPolicy) string {
	out := make([]string, 0, len(policies))
	for _, policy := range policies {
		out = append(out, policy.Name)
	}

	return "several policies select this pod: " + strings.Join(out, ", ")
}

// inject prepends the sidecar: anything ordered before it has unfiltered egress.
func inject(pod *corev1.Pod, settings sidecarSettings, configMapName, policyName string) {
	pod.Spec.InitContainers = append([]corev1.Container{container(settings, configMapName)}, pod.Spec.InitContainers...)
	pod.Spec.Volumes = append(pod.Spec.Volumes, policyVolume(configMapName))

	if pod.Annotations == nil {
		pod.Annotations = map[string]string{}
	}

	pod.Annotations[InjectedAnnotation] = policyName

	maps.Copy(pod.Annotations, scrapeAnnotations(settings))

	if settings.events {
		mount := true
		pod.Spec.AutomountServiceAccountToken = &mount
	}
}
