---
name: offensive-ssti
description: "Review server-side template rendering code, trace user input into template source, harden engine sandboxes and autoescape settings, and remediate template injection with fixed templates and context data."
---

# Template Injection Review and Hardening

Review where untrusted input can become template source, then move it into context data behind fixed templates.

## Use when

- Reviewing template render calls in Python, PHP, Java, Node, or Ruby code.
- Tracing request data into template source, names, or paths.
- Auditing an engine's sandbox, autoescape, or helper configuration.
- Assessing user-authored or uploaded template features.

## Procedure

1. Inventory every render call and the template source it uses.
2. Classify each call as fixed-source or built from input.
3. Trace request parameters, bodies, headers, and stored values to each sink.
4. Flag any path where input reaches source, a template name, or an expression string.
5. Record engine, version, sandbox state, and autoescape state per finding.
6. Propose the fixed call with a template file and context variables.

## Sinks to find

- Jinja2/Mako: `render_template_string(`, `Environment.from_string(`, `Template(`.
- Twig/Pebble: `createTemplate(`, `getLiteralTemplate(`.
- Freemarker/Velocity: `new Template(`, `processTemplate(`, `evaluate(`.
- Thymeleaf/Spring: `__${...}__` preprocessing, request-built view names, expression strings.
- Node: `renderString(`, `Handlebars.compile(`, `ejs.render(`, `pug.render(` with a string.
- Ruby: `ERB.new(`, `render inline:` with interpolation.
- Any `render(base + user)`, `getTemplate(param)`, or `display($_GET[...])`.

```bash
rg -n "render_template_string|from_string|createTemplate|getLiteralTemplate" --glob '*.{py,php,java}'
rg -n "new Template|processTemplate|evaluate\(" --glob '*.java'
rg -n "renderString|Handlebars\.compile|ejs\.render\(|pug\.render\(" --glob '*.{js,ts}'
rg -n "render\s*\(\s*[^'\"]*\+|getTemplate\s*\(\s*[^'\"]*\+" --glob '*.{py,php,java,rb,js,ts}'
```

## Per-engine review

| Engine | Remove | Fixed shape |
|--------|--------|-------------|
| Jinja2 | `render_template_string`, `from_string` | `render_template("x.html", name=name)` |
| Twig | `createTemplate` | `$twig->render("x.twig", ["name" => $n])` |
| Freemarker | `new Template(Reader)`, `processTemplate` | `cfg.getTemplate("x.ftl").process(model, out)` |
| Velocity | `evaluate(...)` | `getTemplate("x.vm").merge(ctx, w)` |
| Pebble | `getLiteralTemplate` | `getTemplate("x.peb").evaluate(w, ctx)` |
| Thymeleaf | request-built view names, SpEL preprocessing | fixed view + model, `th:text` |
| Handlebars | `compile(stringFromRequest)` | `compile(fixedFile)(context)` |
| EJS | `render(stringFromRequest)` | `renderFile("x.ejs", data)` |
| Nunjucks | `renderString` | `render("x.njk", ctx)` |

```python
# Vulnerable
render_template_string("Hi " + request.args["name"])
# Fixed
render_template("hello.html", name=request.args["name"])
```

```javascript
// Vulnerable
ejs.render("Hi " + req.query.name, {});
// Fixed
ejs.renderFile("views/hello.ejs", { name: req.query.name });
```

## Hardening settings

| Engine | Control |
|--------|---------|
| Jinja2 | `SandboxedEnvironment(autoescape=True)`; restrict globals and filters |
| Twig | `SandboxExtension` with a function/filter/tag allowlist |
| Freemarker | `ALLOWS_NOTHING_RESOLVER`; `setAPIBuiltinEnabled(false)` |
| Velocity | `SecureUberspector`; restrict `$class` and tool access |
| Thymeleaf | disable SpEL preprocessing; use `th:text`, not `th:utext` |
| Handlebars | reviewed helpers only; use `Object.create(null)` contexts |
| EJS | `compileDebug: false`; pin options server-side |
| Nunjucks | keep autoescape on; block user-authored unbuffered code |

## Logic-less and user-authored templates

- Logic-less engines still resolve helpers and partials; keep both fixed and reviewed.
- Sandbox user-authored templates with an explicit tag/filter allowlist; store them server-side, render read-only, reject introspection and external includes.

## Detection signatures

- Delimiters: `{{ }}`, `{% %}`, `<% %>`, `#{`, `#set(`, `<#assign`.
- Reflection tokens: `__class__`, `__subclasses__`, `getRuntime`, `ProcessBuilder`, `forName`, `T(java.lang`.
- Engine errors surfaced to users: `jinja2.exceptions`, `Twig\Error`, `freemarker.core`, `PebbleException`.
- Web workers spawning `sh`, `bash`, `curl`, or `nslookup`, or writing files under the web root; correlate with delimiter-bearing requests in the same window.

## Verify

1. Use a staging build and a test account you own; never production data.
2. Send literal delimiter text as data, e.g. `{{7*7}}` in the `name` field.
3. Confirm the output shows `{{7*7}}` literally; `49` means input reached source.
4. Repeat per engine using its delimiters only as literal text.
5. Send `<b>canary</b>` as data and confirm it is escaped in output.
6. Stop on any sign of evaluation; preserve logs and escalate.

## Remediate

- [ ] Replace input-derived rendering with fixed templates and context variables.
- [ ] Remove concatenation, f-strings, and interpolation from template source.
- [ ] Resolve template names and paths from a server-side allowlist.
- [ ] Drop literal/string template APIs from request paths.
- [ ] Enable sandbox, autoescape, and hardening settings; record policy in config management.
- [ ] Add CI checks (grep, Semgrep, AST) for the listed sinks with a reviewed allowlist.
- [ ] Add log and WAF detections for delimiters and reflection tokens.
- [ ] Re-run the literal-delimiter test after each fix and record evidence.

## References

- CWE-1336: https://cwe.mitre.org/data/definitions/1336.html
- OWASP WSTG INPVAL-18: https://owasp.org/www-project-web-security-testing-guide/
- Jinja2 Sandbox: https://jinja.palletsprojects.com/en/3.1.x/sandbox/
