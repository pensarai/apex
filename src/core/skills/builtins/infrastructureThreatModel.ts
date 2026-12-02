import type { BuiltInSkill } from "../types";

export const INFRASTRUCTURE_THREAT_MODEL_SKILLS: readonly BuiltInSkill[] = [
  {
    slug: "aws-threat-model",
    manifest: {
      name: "aws-threat-model",
      description:
        "Use for evidence of AWS accounts, VPCs, security groups, PrivateLink, peering, AWS WAF or AWS workload IAM roles.",
    },
    instructions: `# AWS infrastructure threat modeling

## Purpose
Document the expected AWS network and identity boundaries and what the available evidence establishes about them.

## Invariants
Treat Terraform and account metadata as configuration evidence. Record observed reachability and effective access separately, with the applicable source, destination, protocol and identity.

## Workflow
1. Place workloads and entry points in their account, region, VPC and subnet when known. Map intended cross-subnet and cross-VPC flows using available routes, peering or transit attachments, VPC endpoints, DNS, security groups and network ACLs. Record which parts of the path lack evidence.
2. For private endpoints, identify the endpoint type and associated service, then document policies, routing or DNS associations where applicable. Evaluate public access separately. For WAF, distinguish an ACL listing from a documented association, rule action and enforcement mode.
3. For workload identities, record the intended resource access and the observed role association. Document trust policy, permission boundaries and relevant resource or organization policies when available. Treat account-wide least privilege and key rotation as configuration-review questions with their own evidence.

## Verification
Each stated control names its enforcement point and evidence. Mark effective access and undocumented policy details as unknown where evidence is incomplete.

## Deliverables
Record boundary controls, component trust assumptions, and gaps with evidence references.`,
  },
  {
    slug: "azure-threat-model",
    manifest: {
      name: "azure-threat-model",
      description:
        "Use for evidence of Azure subscriptions, VNets, Private Link, network security groups, Azure WAF or Microsoft Entra workload identities.",
    },
    instructions: `# Azure infrastructure threat modeling

## Purpose
Document the expected reachability and identity controls for Azure workloads and services.

## Invariants
Record the applicable tenant, subscription, network and identity. Preserve the distinction between deployed configuration, intended configuration and live observations.

## Workflow
1. Map relevant VNets and subnets. For intended flows, identify peering, user-defined routes, firewall policies, and network security group associations at the subnet or network interface where documented.
2. For Private Link, record the private endpoint's target subresource, the relevant DNS zones and links, and the service's public network access setting as separate evidence. For edge services, record any Front Door or Application Gateway WAF association and policy mode.
3. For Microsoft Entra groups and managed identities, document intended access, the role assignment scope and whether available evidence covers management-plane or service data access. Record inheritance, conditional access assumptions, and permission gaps only where they are relevant and supported by the inputs.

## Verification
Each control identifies the affected resource, scope and evidence. Flag missing route, DNS or role-assignment evidence as an open question.

## Deliverables
Record Azure boundaries, their scoped controls, and component trust assumptions with evidence references.`,
  },
  {
    slug: "cato-networks-threat-model",
    manifest: {
      name: "cato-networks-threat-model",
      description:
        "Use for evidence of Cato Networks sites, Sockets, Cato Client, Cato SDP or Cato WAN and Internet Firewall policies. Combine with an applicable cloud or on-premises skill.",
    },
    instructions: `# Cato Networks threat modeling

## Purpose
Document where Cato enforces identity, device and network controls across connected environments.

## Invariants
Keep the user's identity, device posture, network origin and traffic direction with each claim. A rule applies only to the traffic and conditions supported by the evidence.

## Workflow
1. Identify relevant sites, local network ranges, connected cloud networks, remote users and documented route or traffic steering boundaries. Record the connection from each source segment to the destination service when the available evidence describes it.
2. Distinguish WAN Firewall rules for private traffic, Internet Firewall rules for internet traffic and local controls for traffic that stays at a site. Capture documented rule scope, order, action, exceptions and logging, including relevant user groups or device conditions.
3. For employee and administrator access, document expected identity and device requirements and the protected destinations. Note open questions about local segmentation, remote access, or conflicting configuration for a named boundary.

## Verification
Tie each claim to a policy, site configuration, log excerpt or other scoped evidence. Mark enforcement as unknown if the traffic path or rule matches are unverified.

## Deliverables
Record controls at the boundaries they cover and document any relevant identity or device trust assumptions.`,
  },
  {
    slug: "on-premises-threat-model",
    manifest: {
      name: "on-premises-threat-model",
      description:
        "Use for documented office LANs, VLANs, datacenters, private management networks or on-premises services such as Proxmox, Nomad, CoreDNS, OpenBao and PostgreSQL.",
    },
    instructions: `# On-premises infrastructure threat modeling

## Purpose
Document the separation between employee, workload and administrative access on premises.

## Invariants
Treat private addressing and a shared LAN as placement evidence. Describe actual enforcement, where known, through the documented network and service controls.

## Workflow
1. Model each documented physical site and network segment. Identify documented employee, server, guest and management networks, and the ACLs, firewalls or host controls that enforce their intended separation.
2. Separate management interfaces from the services they administer. For hypervisors and orchestrators, record administrative roles and expected access to management functions. For DNS, secrets stores and databases, document their intended clients and the relevant authentication, authorization and logging controls.
3. Identify which assumptions depend on network origin and which depend on identity. Where a shared LAN or undocumented control limits confidence, record the applicable source and destination and the evidence that would clarify the boundary.

## Verification
Each claimed control identifies who or what it applies to and the configuration or observation supporting it. Record remaining uncertainty against the relevant scope.

## Deliverables
Record sites, segments, boundary controls and component trust assumptions with evidence references.`,
  },
];
