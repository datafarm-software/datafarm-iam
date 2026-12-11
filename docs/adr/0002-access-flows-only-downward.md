---
status: accepted
---

# Access flows only downward through the node hierarchy

A grant gives a user a role on a node and everything beneath it, never above or beside it. A grant must target a node at or below the user's home node, and a database trigger enforces this. DataFarm owns the root node, vendors sit under it, and clients under vendors. DataFarm support staff are ordinary users with grants at the root, so there is no cross-organization exception. Hierarchies only grow downward: inserting a node mid-hierarchy and merging organizations are out of scope.

We chose this over upward or lateral sharing because it keeps the model to one additive grant kind with no deny rules. Any question of the form "can this user reach this device?" reduces to an ltree ancestor check, and a client organization can never gain visibility into its vendor or into a sibling client.

## Consequences

- Tenant isolation follows from the structure and does not depend on per-tenant rules.
- Cross-organization access, such as one user serving two unrelated clients, needs a grant at a common ancestor or a second user account. Revisit if that becomes common.
- Restructuring (mergers, inserting a level) is unsupported. `move_node` stays in the schema but is not exposed through the API and has no downward-only guard.
- The ltree depth cap is 12. A deeper hierarchy needs a migration.
- Administration follows the same rule: an `admin` grant on the target node or an ancestor. Initially only DataFarm root members hold one, and vendor admins become possible later without code change.
