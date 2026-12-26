# Glossary

This glossary explains cloud and Kubernetes terms that are useful when reading cloudsentinel documentation and findings.

## Terms

**Alert**
A notification that a condition needs attention, such as a policy failure, unusual activity or an unhealthy workload.

**Audit log**
A record of who or what performed an action, when it happened and what changed. Audit logs support investigation and accountability.

**Cluster**
A set of machines or nodes managed together to run containerised workloads.

**Deployment**
A Kubernetes resource that manages a set of identical pods and updates them in a controlled way.

**Finding**
A reported observation from a check, scan or review. A useful finding states the resource, evidence, severity and suggested action.

**Ingress**
A Kubernetes resource that routes external HTTP or HTTPS traffic to services in a cluster.

**Namespace**
A boundary inside a cluster used to group resources and apply access or resource controls.

**Node**
A machine that runs workloads in a cluster.

**Policy**
A rule that defines what is allowed or required, such as which images may run or which ports may be exposed.

**Pod**
The smallest deployable unit in Kubernetes, usually containing one main container and any closely related helper containers.

**RBAC**
Role based access control. RBAC grants permissions through roles so access can be reviewed and limited.

**Service**
A stable network endpoint for a set of pods, allowing other workloads to reach them without tracking individual pod addresses.

**Severity**
A rating of how urgent or risky a finding is. Severity should consider exposure, data sensitivity and exploitability.

**Workload**
An application or process running in the cloud or cluster.

## Review notes

When reporting a finding, include the cluster, namespace, resource name and time observed. Avoid copying secrets or tokens into issues, logs or screenshots.
