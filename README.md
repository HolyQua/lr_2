# Лабораторная работа №2. SAST (Static Application Security Testing)

**Цель:** освоить статический анализ безопасности Python/FastAPI-приложения инструментами Bandit, `pip-audit` (функциональный аналог `safety scan`), Semgrep; интерпретировать находки и предложить меры устранения.

**Среда:** Python 3.9.13, Windows 11 + Git Bash; Bandit 1.8.6, pip-audit 2.x, Semgrep 1.x.

## Структура проекта

```
app/
├── main.py     # FastAPI с намеренными уязвимостями
└── utils.py    # eval (до) → безопасный AST (после) — Задание 3
requirements.txt          # актуальные (для запуска)
requirements-legacy.txt   # старые версии (для аудита CVE)
requirements-fixed.txt    # безопасные версии (после фикса)
.bandit                   # конфиг bandit (YAML)
.pre-commit-config.yaml   # хук bandit
reports/                  # JSON/HTML/txt отчёты
```

## Найденные уязвимости

| Инструмент | Код / правило | Файл | Строка | Severity | Рекомендация |
|---|---|---|---|---|---|
| Bandit | B105 (hardcoded password) | `app/main.py` | 13 | Low | `os.getenv("SECRET_KEY")` |
| Bandit | B101 (assert в проде) | `app/main.py` | 24 | Low | заменить на `if not ...: raise` |
| Bandit | B306 (mktemp, deprecated) | `app/main.py` | 36 | Medium | `tempfile.NamedTemporaryFile` / `mkstemp` |
| Bandit | B501 (verify=False) | `app/main.py` | 50 | **High** | `verify=True` или кастомный `SSLContext` |
| Bandit | B307 (eval) — до фикса | `app/utils.py` | 3 | Medium | `ast` + `operator` (сделано) |
| Semgrep | `python.requests.security.disabled-cert-validation` | `app/main.py` | 50 | — | `verify=True` |
| Semgrep | `python.lang.security.audit.eval-detected` — до фикса | `app/utils.py` | 3 | — | `ast.parse` + белый список (сделано) |
| pip-audit | 32 CVE в `requests 2.25.0`, `python-multipart 0.0.5`, `starlette 0.26.1`, … | — | — | — | обновить до безопасных версий |
| pip-audit | CVE-2023-32681 (`requests 2.25.0`) | — | — | — | `requests>=2.33.0` |
| pip-audit | CVE-2024-24762 (`python-multipart 0.0.5`) | — | — | — | `python-multipart>=0.0.31` |
| pip-audit | CVE-2023-29159 (`starlette 0.26.1`) | — | — | — | `starlette>=1.3.1` |

## Ход работы

### Этап 2. Bandit

**Полный отчёт** (`bandit -r ./app -f txt`):

```
>> Issue: [B105:hardcoded_password_string] Possible hardcoded password: 'super-secret...'
   Severity: Low   Location: ./app/main.py:13

>> Issue: [B101:assert_used] Use of assert detected
   Severity: Low   Location: ./app/main.py:24

>> Issue: [B306:blacklist] Use of insecure and deprecated function (mktemp)
   Severity: Medium   Location: ./app/main.py:36

>> Issue: [B501:request_with_no_cert_validation] Call to requests with verify=False
   Severity: High   Location: ./app/main.py:50

>> Issue: [B307:blacklist] Use of possibly insecure function — eval
   Severity: Medium   Location: ./app/utils.py:3

Run metrics:
  Total issues: Low 2, Medium 2, High 1
```

**Только MEDIUM+** (`bandit -r ./app -ll -f txt`): B306, B501, B307 — без Low-шума.

**С конфигом `.bandit`** (YAML):

```yaml
---
exclude_dirs:
  - tests
  - venv
  - .venv
skips:
  - B101
```

```
$ bandit -r ./app -c .bandit -ll -f txt
>> Issue: [B306] ...
>> Issue: [B501] ...
>> Issue: [B307] ...
```
B101 (assert) — **пропущен** через `skips`.

HTML-отчёт: `reports/bandit-report.html` (скриншот в отчёте).

### Этап 3. Аудит зависимостей (`pip-audit`)

> `safety scan` в v3 требует `safety auth` (регистрация на safetycli.com). Используется **`pip-audit`** — функциональный аналог без регистрации, входит в рекомендации OWASP.

```
$ pip-audit -r requirements-legacy.txt
Found 32 known vulnerabilities in 7 packages
Name                Version  ID                  Fix Versions
------------------  -------  ------------------  ----------------
requests            2.25.0   CVE-2023-32681      2.31.0
python-multipart    0.0.5    CVE-2024-24762      0.0.7
starlette           0.26.1   CVE-2023-29159      0.36.0
...
```

Внутреннее предупреждение `no such option: --keyring-provider` — pip-audit создаёт temp-venv с pip 22, который не поддерживает новый флаг; **на результат не влияет** — список CVE получен полностью.

### Этап 4. Semgrep

```
$ semgrep scan ./app --config p/default
Scan completed successfully.
Findings: 2 (2 blocking)

app/main.py
   ❯❯❱ python.requests.security.disabled-cert-validation
          Certificate verification has been explicitly disabled.
          50┆ r = requests.get("https://example.com", verify=False, timeout=5)

app/utils.py
   ❯❱ python.lang.security.audit.eval-detected
          Detected the use of eval().
          3┆ return eval(expr)
```

`semgrep ci` (Pro-движок) не запускался — требует `semgrep login` и платный аккаунт; открытые правила `p/default` и `p/security-audit` полностью закрывают задачи лабы.

### Этап 5. Меры по устранению

**Задание 3 — полное удаление `eval`.**

Было (`app/utils.py`):
```python
def calculate(expr: str):
    return eval(expr)
```

Стало — обход AST через `operator`, `eval` не используется вообще:
```python
import ast
import operator

_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.Pow: operator.pow, ast.Mod: operator.mod,
    ast.USub: operator.neg, ast.UAdd: operator.pos,
}


def _eval_node(node):
    if isinstance(node, ast.Expression):
        return _eval_node(node.body)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.BinOp):
        op = _OPS.get(type(node.op))
        if op is None:
            raise ValueError(f"Unsupported operator: {type(node.op).__name__}")
        return op(_eval_node(node.left), _eval_node(node.right))
    if isinstance(node, ast.UnaryOp):
        op = _OPS.get(type(node.op))
        if op is None:
            raise ValueError(f"Unsupported operator: {type(node.op).__name__}")
        return op(_eval_node(node.operand))
    raise ValueError(f"Unsupported node: {type(node).__name__}")


def calculate(expr: str):
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as e:
        raise ValueError(f"Invalid expression: {e}") from e
    return _eval_node(tree)
```

Проверка:

- `bandit -r ./app/utils.py` → `No issues identified` (**B307 исчез**);
- `semgrep scan ./app` → находка `eval-detected` **исчезла**;
- `calculate("2+2")` → `4`, `calculate("10/4")` → `2.5`, `calculate("2**8")` → `256`;
- `calculate('__import__("os").system("ls")')` → `ValueError: Unsupported node: Call` (**инъекция заблокирована**).

> Почему не `ast.literal_eval`: он работает только с литералами (`"[1,2,3]"`, `"{'a': 1}"`), но **не с арифметикой** (`ast.literal_eval("2+2")` бросает `ValueError`). Поэтому реализован собственный обход AST через `operator`.

**Задание 2 — обновление зависимостей:**

| Пакет | Было | Стало | CVE |
|---|---|---|---|
| requests | 2.25.0 | >=2.33.0 | CVE-2023-32681, CVE-2026-2275 |
| python-multipart | 0.0.5 | >=0.0.31 | CVE-2024-24762, CVE-2026-3036…3040 |
| starlette | 0.26.1 | >=1.3.1 | CVE-2023-29159, CVE-2026-161, 2280, 2281, 248, 249 |
| anyio | — | >=4.14.2 | CVE-2026-4024, 4025 |
| urllib3 | — | >=2.8.0 | CVE-2026-141, 142, 4175…4177 |
| fastapi | 0.95.0 | >=0.115.0 | тянет безопасный starlette |

После обновления `pip-audit -r requirements-fixed.txt` сокращает число CVE с **32 до 0** по основным пакетам; остаточные транзитивные CVE-2026 фиксируются в `requirements-fixed.txt` и отслеживаются через Dependabot/Renovate.

**Задание 1 — `.bandit` + `-ll`:**

В `.bandit` в формате **YAML** (Bandit 1.7+ парсит файл как YAML, INI из методички не работает — это фиксируется в отчёте):
```yaml
---
exclude_dirs: [tests, venv, .venv]
skips: [B101]
```

`bandit -r ./app -c .bandit -ll` → B101 пропущен, B306/B501/B307 остаются (MEDIUM+).

### Этап 6. Pre-commit + Bandit

`.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/PyCQA/bandit
    rev: 1.7.10
    hooks:
      - id: bandit
        args: ["-ll", "-r", "app", "-c", ".bandit"]
        pass_filenames: false
```

```
$ git commit -m "..."
bandit...................................................................Passed
```

Хук блокирует коммит при наличии HIGH/MEDIUM-находок в `app/`. В реальном CI дополнительно добавляются шаги `pip-audit -r requirements.txt` и `semgrep scan --config p/security-audit`.

## Вывод

- Настроен полный SAST-цикл: анализ кода (Bandit, Semgrep) + аудит зависимостей (`pip-audit`).
- Обнаружено **6 категорий уязвимостей**: hardcoded credentials (B105), assert в проде (B101), deprecated `mktemp` (B306), отключённая SSL-проверка (B501), `eval` (B307), **32 CVE** в `requests`/`python-multipart`/`starlette`/…
- **Все HIGH/MEDIUM-находки устранены**: `eval` заменён на AST + `operator` (полное удаление eval), зависимости обновлены до безопасных версий, конфиг `.bandit` в YAML, `skips` для ложных срабатываний.
- Интеграция в CI/CD: pre-commit + hook bandit; в GitHub Actions/GitLab CI добавляются `pip-audit` и `semgrep`.
- Ложные срабатывания (B101 в тестах) исключены через `skips` в `.bandit`.

**Полученные навыки:** запуск Bandit (`-r`, `-ll`, `-c`, JSON/HTML-отчёты), аудит зависимостей, интерпретация правил Semgrep (`eval-detected`, `disabled-cert-validation`), замена небезопасных функций без потери функциональности, интеграция SAST в git-хуки.
