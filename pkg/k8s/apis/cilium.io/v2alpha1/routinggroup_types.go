// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package v2alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:categories={cilium},singular="ciliumroutinggroup",path="ciliumroutinggroups",scope="Cluster",shortName={crg}
// +kubebuilder:printcolumn:JSONPath=".metadata.creationTimestamp",name="Age",type=date
// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +deepequal-gen=false

// CiliumRoutingGroup defines a group of nodes whose pods can reach each other
// natively (without encapsulation) in hybrid routing mode.
//
// Two nodes route traffic between their pods natively if there is at least
// one CiliumRoutingGroup whose node selector matches both of them. Traffic
// between nodes that don't share any group is tunneled.
type CiliumRoutingGroup struct {
	// +deepequal-gen=false
	metav1.TypeMeta `json:",inline"`
	// +deepequal-gen=false
	// +kubebuilder:validation:Optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Spec is the desired state of the routing group.
	//
	// +kubebuilder:validation:Required
	Spec CiliumRoutingGroupSpec `json:"spec"`
}

// +deepequal-gen=false
type CiliumRoutingGroupSpec struct {
	// NodeSelector selects the nodes that belong to this group, by node
	// labels. If not supplied, the group selects no nodes. If empty, it
	// selects all nodes.
	//
	// +kubebuilder:validation:Required
	NodeSelector *metav1.LabelSelector `json:"nodeSelector"`
}

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:object:root=true
// +deepequal-gen=false

// CiliumRoutingGroupList is a list of CiliumRoutingGroup objects.
type CiliumRoutingGroupList struct {
	// +deepequal-gen=false
	metav1.TypeMeta `json:",inline"`
	// +deepequal-gen=false
	metav1.ListMeta `json:"metadata"`

	// Items is a list of CiliumRoutingGroups.
	Items []CiliumRoutingGroup `json:"items"`
}
