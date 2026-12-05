---
name: offensive-sqli
description: "Review and remediate SQL injection: trace sources to sinks, bind parameters, allowlist identifiers, audit ORMs, restrict database privileges, and add detection."
---

# SQL Injection Review and Remediation

## Use when

- Reviewing code that builds or executes SQL.
- Hardening a database tier or ORM configuration.
- Investigating SQL errors, injection alerts, or a suspected data-access flaw.

## Procedure

1. List sources reaching a query: query/form parameters, path segments, cookies, headers, JSON/XML bodies, GraphQL arguments, RPC messages.
2. List sinks: `Statement.execute*`, `Cursor.execute`, `Pool.query`, `connection.query/execute`, `PDO::query/exec`, `createQuery`, `sequelize.query`, `$queryRawUnsafe`, `$executeRawUnsafe`, raw-SQL helpers.
3. Grep for concatenation or interpolation near `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `WHERE`, `ORDER BY` and `+`, `.`, `%`, `${`, `f"`.
4. Grep raw-fragment APIs: `literal(`, `whereRaw(`, `raw(`, `createQuery(`, `createNativeQuery(`, `$queryRawUnsafe`.
5. Confirm reachability and whether the value is bound.
6. Fix by keeping SQL text constant and binding values.

## Parameterization

```java
// VULNERABLE
String sql = "SELECT id, email FROM users WHERE email = '" + req.getParameter("email") + "'";
st.executeQuery(sql);
// FIXED
try (PreparedStatement ps = conn.prepareStatement(
        "SELECT id, email FROM users WHERE email = ?")) {
    ps.setString(1, req.getParameter("email"));
    try (ResultSet rs = ps.executeQuery()) { /* consume */ }
}
```

```python
cur.execute("SELECT id, email FROM users WHERE email = '%s'" % email)   # VULNERABLE
cur.execute("SELECT id, email FROM users WHERE email = %s", (email,))   # FIXED
```

```js
await pool.query(`SELECT id, email FROM users WHERE email = '${email}'`);        // VULNERABLE
await pool.query('SELECT id, email FROM users WHERE email = $1', [email]);       // FIXED
await pool.execute('SELECT id, email FROM users WHERE email = ?', [email]);      // mysql2
```

```php
<?php
$pdo->query("SELECT id, email FROM users WHERE email = '" . $_GET['email'] . "'"); // VULNERABLE
$stmt = $pdo->prepare('SELECT id, email FROM users WHERE email = :email');        // FIXED
$stmt->execute([':email' => $_GET['email']]);
```

Set `PDO::ATTR_EMULATE_PREPARES => false` where supported. Placeholder style varies by driver; the value must always be a separate argument.

## Dynamic identifiers

Placeholders bind values only. Map table names, column names, and sort directions through a closed allowlist.

```python
SORT_COLUMNS = {"created": "created_at", "email": "email", "name": "last_name"}
SORT_DIRECTIONS = {"asc": "ASC", "desc": "DESC"}
column = SORT_COLUMNS.get(request.args.get("sort"), "created_at")
direction = SORT_DIRECTIONS.get(request.args.get("dir"), "ASC")
sql = f"SELECT id, email FROM users ORDER BY {column} {direction} LIMIT 100"
```

Never accept a raw `ORDER BY` clause, table name, or `WHERE` fragment from input.

## ORM checks

- **Sequelize:** use `replacements`; never pass request data to `literal()`.
  `sequelize.query('... WHERE email = :email', { replacements: { email } })`
- **Prisma:** tagged templates parameterize; `$queryRawUnsafe`/`$executeRawUnsafe` do not.
  `` prisma.$queryRaw`SELECT id FROM users WHERE email = ${email}` ``
- **Knex:** `where('email', email)` or `whereRaw('email = ?', [email])`; allowlist identifiers.
- **Hibernate/HQL:** named parameters only; never build HQL strings.
  `session.createQuery("FROM User WHERE name = :name").setParameter("name", input)`

Audit known unsafe patterns: Sequelize `literal` from request data (CVE-2023-22578), TypeORM `findOne` with a string `where` (<0.3.12), string-built HQL (Hibernate 6.x query-cache poisoning), Prisma unsafe raw APIs (<4.11). Pin patched versions and re-review raw call sites after upgrades.

## NoSQL, GraphQL, Cypher

- Reject object-valued scalars; validate bodies against a strict schema.
- Never pass a raw request object as a filter; allowlist filterable fields.
- GraphQL: enforce input types, validate variables, use parameterized data access.
- Cypher: driver parameters for values; allowlist labels, relationship types, and property names.

## Database hardening

- Grant runtime accounts only the DML they need on the objects they need; no DBA role.
- Use separate read-only credentials for reporting.
- Disable unneeded features: MSSQL `xp_cmdshell` and OS procedures, MySQL `FILE`/`LOCAL INFILE`, PostgreSQL `COPY ... PROGRAM` and untrusted languages, Oracle Java/OS extensions.
- Block database egress; return generic errors; store connection strings in a secret manager; use TLS.

## Verify

1. In staging, with a test account, submit a single `'` to one test parameter.
2. Confirm a generic error with no SQL text, schema, or version.
3. Confirm a detection event fired for the request.

Do not extract data, dump schema, read/write files, or execute commands. A valid proof is a request ID, a generic client error, and a matching alert.

## Detection

```
index=web sourcetype=access_combined
| regex _raw="(%27|'|--)[^\n]*((%27|'|--))"
| eval suspected=if(match(_raw,"(?i)(union|select|insert|update|delete|drop|alter|exec)"),"high","low")
| where suspected="high"
| table _time, src_ip, uri, user_agent, status
```

Alert also on database audit syntax errors, permission failures, statements from application accounts against unexpected objects, and SQL-error spikes per client or endpoint. Baseline traffic and suppress known scanners and health checks.

## Remediate

- [ ] Replace concatenated/interpolated SQL with bound parameters.
- [ ] Use prepared statements or the ORM binding API at every sink.
- [ ] Resolve dynamic identifiers through allowlists.
- [ ] Restrict `literal`, `$queryRawUnsafe`, `$executeRawUnsafe`, `whereRaw`, and string-built HQL to trusted constants.
- [ ] Validate request shapes; reject object-valued scalars.
- [ ] Enforce least privilege and separate reporting accounts; disable unneeded engine features.
- [ ] Return generic errors; store secrets in a manager; enable TLS.
- [ ] Deploy and tune detection; add regression tests for high-risk endpoints.

## References

- OWASP ASVS 5.3.4; PCI DSS 6.2.4; CWE-89; OWASP SQL Injection Prevention Cheat Sheet.
