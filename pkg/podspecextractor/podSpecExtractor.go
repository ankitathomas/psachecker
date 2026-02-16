package podspecextractor

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/pod-security-admission/admission"
	"k8s.io/apimachinery/pkg/runtime"
	operatorv1alpha1 "github.com/operator-framework/api/pkg/operators/v1alpha1"
)

type MultiSpecExtractor struct {
	admission.PodSpecExtractor
}

type PodInfo struct {
	*metav1.ObjectMeta
	*corev1.PodSpec
}

func NewMultiSpecExtractor() MultiSpecExtractor {
	return MultiSpecExtractor{
		PodSpecExtractor: admission.DefaultPodSpecExtractor{},
	}
}

// HasPodSpec determines if a resource type provided potentially 
// has at least one pod spec template
func (m *MultiSpecExtractor) HasPodSpec(gr schema.GroupResource) bool {
	if gr == operatorv1alpha1.Resource("clusterserviceversions") {
		return true
	}
	return m.PodSpecExtractor.HasPodSpec(gr)
}

func (m *MultiSpecExtractor) ExtractPodSpecs(obj runtime.Object) ([]PodInfo, error){
	switch o := obj.(type) {
	case *operatorv1alpha1.ClusterServiceVersion:
		var podInfos []PodInfo
		for _, p := range o.Spec.InstallStrategy.StrategySpec.DeploymentSpecs {
			podInfos = append(podInfos, PodInfo{&p.Spec.Template.ObjectMeta, &p.Spec.Template.Spec})
		}
		return podInfos, nil
	default:
		// fallback to default PodSpec extractor
		objMeta, podSpec, err := m.PodSpecExtractor.ExtractPodSpec(o)
		if err != nil {
			return nil, nil
		}
		if objMeta == nil && podSpec == nil {
			return nil, nil
		}
		return []PodInfo{{objMeta, podSpec}}, nil
	}
}