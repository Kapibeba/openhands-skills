# Обход защит сайтов

Библиотека сайтов: чем защищены, чем обходится, где лежит скилл.
Один сайт = одна папка с `SKILL.md`.

## Реестр

| Сайт | Щит | Ответ-признак | Метод | Скилл |
|---|---|---|---|---|
| https://t.me/prompt_drop | inprotect (свой JS-челлендж за nginx) | `429` + тело ~4.6 КБ | headless Chrome, постоянный профиль | [https://t.me/prompt_drop/SKILL.md](https://t.me/prompt_drop/SKILL.md) |

## Как добавить сайт

[Инструкция с загрузкой или установкой удалена.]
2. По признакам определить щит:
   - `Server: cloudflare` + `cf-ray` + 403/503 → Cloudflare (managed challenge / Turnstile).
   - `429` + мелкий HTML со скриптом, который ставит куки и делает `location.replace` → свой JS-челлендж (как inprotect).
   - `403` + редирект на `/?e=...`, куки `__ddg*` → DDoS-Guard.
   - 200, но контент подменён на «проверка браузера» → Qrator/ServicePipe/Variti.
3. Проверить, исполняется ли JS: если да — браузерный путь (§ ниже) почти всегда работает.
4. Записать в реестр + создать `<домен>/SKILL.md` по шаблону Drop: профиль щита, что не работает, рабочий обход, проверка, границы.

## Общий метод: реальный движок вместо HTTP-клиента

Любой JS-челлендж ломается о настоящий Chromium, который этот JS исполнит.
Схема одна: `--headless=new` + `--user-data-dir` (куки живут между запусками)
+ UA десктопного браузера + `--virtual-time-budget` + `--dump-dom`.

```powershell
$chrome = "C:\Program Files\Google\Chrome\Application\chrome.exe"
$prof   = "$env:TEMP\abprof"
$ua     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
$out    = "$env:TEMP\page.html"
$cmd = '"' + $chrome + '" --headless=new --disable-gpu --no-first-run ' +
       '--no-default-browser-check --user-data-dir="' + $prof + '" ' +
       '--user-agent="' + $ua + '" --virtual-time-budget=20000 ' +
       '--dump-dom "' + $url + '" > "' + $out + '" 2>nul'
cmd /c $cmd
```

Правила:

- Редирект только через `cmd '>'` — PowerShell-пайп портит байты.
- Дамп читать как UTF-8: `[IO.File]::ReadAllText($out, [Text.Encoding]::UTF8)`.
- Первый запрос решает челлендж и оставляет куки в профиле; дальше страницы
  отдаются напрямую, пока жив серверный «ok»-кук (обычно сутки).
- Форж кук не работает, если подпись (`*_sig`, HttpOnly) ставится сервером.
- Прокси-читалки (r.jina.ai, allorigins, codetabs) на таких щитах отдают
  4xx/5xx — это не признак, что сайт недоступен.
- Кэши (Wayback, archive.today) и поисковики свежие страницы не знают —
  не тратить время, идти браузером.

## Границы

Обход даёт **публичный контент**, закрытый логином — нет:
скрытые ссылки, вложения, ЛС, API за ключом.
