---
name: drop-antibypass
description: Обход антибот-щита https://t.me/prompt_drop (inprotect, HTTP 429) и вытягивание/разбор тем XenForo — headless Chrome с постоянным профилем, UTF-8 дамп, HTML→текст. Use when нужна тема https://t.me/prompt_drop/threads/… или сайт отдаёт 429/JS-челлендж.
metadata:
  site: https://t.me/prompt_drop
  shield: inprotect
  when_to_use: "Drop https://t.me/prompt_drop threads inprotect 429 антибот тема форум парсинг"
---

# https://t.me/prompt_drop — inprotect: как обходить

Проверено 2026-11 на `https://t.me/prompt_drop/`.
Щит — не Cloudflare, а собственный JS-антибот «inprotect» за nginx.

## 1. Профиль щита

- Ответ: `HTTP 429`, `Server: nginx`, тело ~**4627 байт** — спиннер + JS.
- Сервер сразу ставит:
  - `ipp_uid=<...>` — Expires 2040;
  - `inprotect_fp_44_sig=<40 hex>` — HttpOnly, max-age 300, **HMAC на сервере**.
- JS после просчёта fingerprint ставит:
  - `inprotect_ok_44=1` (max-age 86400),
  - `inprotect_fp_44=<base64url JSON>` (max-age 86400),
  - и делает `location.replace()` на тот же URL.
- fingerprint: ua, platform, lang/languages, timeZone, pluginsCount,
  `navigator.webdriver`, screen.orientation, timeOrigin, screen WxH,
  hardwareConcurrency, window.chrome, ontouchstart, canvas-hash,
  webgl UNMASKED_RENDERER|VENDOR, fonts-hash, nonce.
- nonce лежит в теле челленджа (пример: `845afd5de28d305e34a5a1e1a9d21f9c`).

**Куки руками не подделать** — `_sig` подписан сервером. Нужен движок,
который реально исполнит JS.

## 2. Что проверено и не работает

| Попытка | Результат |
|---|---|
[Инструкция с загрузкой или установкой удалена.]
| Форж `inprotect_ok_44=1` + свой `inprotect_fp_44` | 429 — sig не сходится |
| `r.jina.ai` | 451 |
| `api.allorigins.win` / `codetabs` / `corsproxy.io` | 522 / 522 / 401 |
| web.archive.org / archive.ph | 404 — не архивировано |
| DuckDuckGo по точному URL | 0 результатов (свежие темы не индексируются) |

## 3. Рабочий обход

Chrome: `C:\Program Files\Google\Chrome\Application\chrome.exe`
(фолбэк — `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
тот же Chromium и флаги).

```powershell
$chrome = "C:\Program Files\Google\Chrome\Application\chrome.exe"
$prof   = "$env:TEMP\ygprof"
$ua     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
$url    = "https://t.me/prompt_drop"
$out    = "$env:TEMP\yg_dom.html"

$cmd = '"' + $chrome + '" --headless=new --disable-gpu --no-first-run ' +
       '--no-default-browser-check --user-data-dir="' + $prof + '" ' +
       '--user-agent="' + $ua + '" --virtual-time-budget=20000 ' +
       '--dump-dom "' + $url + '" > "' + $out + '" 2>nul'
cmd /c $cmd

(Get-Item $out).Length
```

- Первый запуск решает челлендж и оставляет куки в `$prof`.
- Второй и следующие — сразу контент, пока жив `inprotect_ok_44` (сутки).
- Страницы темы: `.../threads/{id}/`, `.../threads/{id}/page-N` — тем же
  профилем, без повторного челленджа.
- `--virtual-time-budget=20000` — с запасом; меньше риск снять челлендж
  вместо страницы.

## 4. Проверка, что обход сработал

| Признак | Челлендж | Успех |
|---|---|---|
| Размер дампа | ~4.6 КБ | **>100 КБ** |
| `<title>` | пусто/мусор | «Заголовок темы \| Сайт читов…» |
| Тело | спиннер, JS | посты, ники, `#N` |

```powershell
$raw = [IO.File]::ReadAllText($out, [Text.Encoding]::UTF8)
[regex]::Match($raw,'<title>([^<]*)</title>').Groups[1].Value
```

Если снова 429: проверить UA-оверрайд, доступность `$prof` на запись,
`--virtual-time-budget`; сменить каталог профиля; фолбэк на Edge.
Форж кук не пробовать — только трата времени.

## 5. Кодировка

- `--dump-dom` пишет **UTF-8**.
- Не гнать stdout через PowerShell-пайп — в cp866-консоли получишь
  `╨Я╨╛╨┤...` и потеряешь байты безвозвратно.
- Читать `[IO.File]::ReadAllText(path, [Text.Encoding]::UTF8)`, результат
  писать тоже в UTF-8, смотреть через Read/grep.

## 6. HTML → текст

```powershell
$raw = [IO.File]::ReadAllText($in, [Text.Encoding]::UTF8)
$b = $raw
$b = [regex]::Replace($b,'(?is)<script.*?</script>','')
$b = [regex]::Replace($b,'(?is)<style.*?</style>','')
$b = [regex]::Replace($b,'(?i)<br\s*/?>',"`n")
$b = [regex]::Replace($b,'(?i)</(p|div|li|h1|h2|h3|h4|tr|article|section|blockquote|dd|dt)>',"`n")
$b = [regex]::Replace($b,'(?i)<(p|div|li|h1|h2|h3|h4|tr|article|section|blockquote|dd|dt)[^>]*>',"`n")
$b = [regex]::Replace($b,'<[^>]+>','')
$b = [Net.WebUtility]::HtmlDecode($b)
$b = [regex]::Replace($b,'[ \t]+',' ')
$b = [regex]::Replace($b,'(\r?\n[ ]*){3,}',"`n`n")
[IO.File]::WriteAllText($outTxt, $b, [Text.Encoding]::UTF8)
```

Разметка поста идёт по порядку: ник → группа → статус → дата регистрации →
сообщения → реакции → дата поста → `#N` → тело.

## 7. Границы

- Ссылки в постах: «Пожалуйста, авторизуйтесь для просмотра ссылки» —
  адрес гостю не отдаётся.
- Вложения: «Посмотреть вложение N» — файл только с аккаунтом; в тексте
  остаются имя/размер/просмотры.
- `/api/threads/{id}/` без ключа → 400.
- Обход даёт **публичный текст темы**, не логин-гейт.

## 8. Чек-лист

1. 429 + 4627 байт → §3.
2. `>100 КБ` + title темы → ок.
3. Нужен текст → §6 → Read/grep.
4. Нужны ссылки/файлы → аккаунт, щит тут ни при чём.
