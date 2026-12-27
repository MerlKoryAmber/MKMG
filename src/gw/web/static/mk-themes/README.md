# MK Themes

В MK 2FA эта копия лежит в `web/assets/mk-themes/`, URL статики — `/assets/mk-themes/…`.

Темы интерфейса наших проектов: **Standard** · **Forest** · **Steampunk** · **ITheme** · **Aurora** · **Winter Lake** · **Christmas Tree**.

| id | Имя | Суть |
|---|---|---|
| `standard` | Standard | Тёмно-синий + золото, без фоновой картинки |
| `forest` | Forest | Тёмно-синий + золото, лес |
| `steampunk` | Steampunk | Латунь/бронза, город |
| `itheme` | ITheme | Брендбук Интеррос (new.interros.ru): сланец + **циан `#0dbfd7`**, без золота; фон «Три вулкана» |
| `aurora` | Aurora | Индиго, бирюза → фиолет → роза; снимок ESA/Webb weic2205a, **CC BY 4.0: подпись авторов обязательна** |
| `lake` | Winter Lake | Ночное озеро: лёд и бронза, снег и гирлянда; картинка сгенерирована |
| `xmas` | Christmas Tree | Ёлки: хвоя и клюква, снег и гирлянда; картинка сгенерирована |

Источник набора: Adm `themes/mk-themes` (с 2026-10-19; ITheme — 2026-10-21 после порта в DNS Panel). Панель Adm держит свою копию в `src/AdManager.Web/wwwroot/app.css` и этот набор не подключает (решение владельца): правите тему здесь — при необходимости повторите правку в панели.

Набор не зависит от стека — обычные CSS, JS и картинки. Подходит для Flask/Django/Jinja, статики, Blazor, nginx+JS.

## Состав

| Файл | Что это |
|---|---|
| `themes.css` | Палитры (`--mk-*`), картинка в шапке/меню/фоне (`.mk-themed-*`), экран входа (`.mk-login-*`). |
| `theme.js` | Выбор темы: default от сервера, личная в `localStorage` по пользователю, `mk.theme:last` для login. |
| `img/` | `forest-2560.jpg`, `steampunk-2560.jpg` / `steampunk-3840.jpg`, `itheme-2560.jpg` / `itheme-3840.jpg`, `aurora-2560.jpg` / `aurora-3840.jpg`, `lake-2560.jpg`, `xmas-2560.jpg` (минимум 2560). |
| `demo.html` | Живой пример — открыть в браузере. |

Скопируйте папку `mk-themes` целиком в статику проекта.

## Подключение

```html
<html data-theme="{{ default_theme }}" data-user="{{ current_user.username }}">
<head>
  <script>window.MK_THEMES = { order: ["standard", "forest", "steampunk", "itheme"], default: "standard" };</script>
  <script src="/static/mk-themes/theme.js"></script>   <!-- в <head>, без async/defer -->
  <link rel="stylesheet" href="/static/mk-themes/themes.css">
  <link rel="stylesheet" href="/static/app.css">        <!-- стили проекта — после набора -->
```

- `data-theme` — тема по умолчанию (`standard` / `forest` / `steampunk` / `itheme`). Нет атрибута — первая из `order`.
- `data-user` — имя вошедшего: личная тема в `localStorage` под `mk.theme:<имя>`. На login атрибут не ставить — берётся `mk.theme:last` или default.
- После login вызовите `mkTheme.syncUser(username)` — подхватит личную тему пользователя.

## Связка с цветами проекта

```css
:root {
  --bg: var(--mk-bg);  --surface: var(--mk-surface);  --border: var(--mk-border);
  --text: var(--mk-text);  --muted: var(--mk-muted);  --heading: var(--mk-heading);
  --accent: var(--mk-accent);  --on-accent: var(--mk-on-accent);  --link: var(--mk-link);
  --ok: var(--mk-ok);  --err: var(--mk-err);  --warn: var(--mk-warn);
}
```

Переменные: `--mk-bg`, `--mk-surface` / `--mk-surface-hover`, `--mk-border` / `--mk-border-light`, `--mk-header` / `--mk-header-dark`, `--mk-text` / `--mk-muted` / `--mk-heading`, `--mk-accent` / `--mk-accent-hover` / `--mk-accent-light`, `--mk-on-accent`, `--mk-link`, `--mk-ok` / `--mk-err` / `--mk-warn`, плюс `--mk-img*` / `--mk-fade-*` / `--mk-login-*` / `--mk-glass-*`.

## Картинка темы в интерфейсе

| Класс | Куда | Что |
|---|---|---|
| `mk-themed-header` | шапка | картинка под затемнением, полоса акцента снизу |
| `mk-themed-side` | левое меню | картинка под плотным затемнением |
| `mk-themed-body` | фон под содержимым | картинка под затемнением |

У Standard картинки нет (`--mk-img: none`) — ровный цвет. У Forest / Steampunk / ITheme — проступает art.

**Панели, KPI, карточки, таблицы — непрозрачные** (`--mk-surface` или `color-mix` с `--mk-bg`, без `backdrop-filter`). Текст читается, картинка видна между блоками. См. «Грабли» ниже.

## Экран входа

```html
<div class="mk-login-art">
  <form class="mk-login-glass">
    <h1>Sign in to your account</h1>
    <label class="mk-login-field"><input name="user" placeholder="User name"></label>
    <label class="mk-login-field"><input name="pass" type="password" placeholder="Password"></label>
    <label class="mk-login-remember"><input type="checkbox"> Remember user name</label>
    <button class="mk-login-submit">Sign in</button>
  </form>
</div>
```

Картинка на весь экран; окно — **левее центра** (`padding-left: ~17.5vw + 24px`, на узких — по центру). У Standard вместо картинки — ровный цвет. `backdrop-filter` на `.mk-login-glass` допустим: блок фиксированный, не скроллится вместе с контентом.

## Меню «тема для себя»

```html
<button onclick="this.querySelector('b').textContent = mkTheme.cycle()">Theme: <b></b></button>
<script>document.querySelector('button b').textContent = mkTheme.get()</script>
```

## Новая тема

1. Картинка в `img/` — 16:9, минимум 2560×1440 (для 4K — ещё 3840×2160), JPEG ~90 %.
2. В `themes.css` — блок `:root[data-theme="имя"] { … }` (скопируйте `forest` / `itheme`, поменяйте цвета, `--mk-img`, `--mk-login-img`, точки кадра).
3. Имя в `MK_THEMES.order` и в default `order` в `theme.js`.
4. Для 4K login — media-query как у steampunk/itheme.

## Грабли переноса (DNS Panel, 2026-10-21)

Ошибки при впиливании набора в живую панель — не повторять:

### 1. `url()` в CSS-переменных резолвится не от `themes.css`

В наборе пути относительные: `url("img/forest-2560.jpg")` — ок, пока фон рисуют **только** классы `.mk-themed-*` / `.mk-login-art` из `themes.css`.

Если проект делает `--ir-bg: var(--mk-img)` и потом `background: var(--ir-bg)` в **своём** `app.css`, браузер ищет файл относительно `app.css` → 404 (`/css/img/...`).

**Как надо:** либо вешать только `.mk-themed-*` из набора, либо в копии для проекта писать абсолютные пути от корня статики, например `url("/mk-themes/img/forest-2560.jpg")`. После смены путей — cache-bust `?v=` у CSS.

### 2. ITheme ≠ золото; Gold ≠ брендбук Интеррос

- Сайт **new.interros.ru** — сланец + **циан `#0dbfd7`**, не золото.
- **ITheme** (`itheme`) — это Interros: циан + «Три вулкана».
- Тема **gold** (золотой текст без картинки) живёт в DNS Panel как отдельный default; в этот набор **не** входит. Не подменять ITheme золотом «по привычке к Interros/gold в старых панелях».

### 3. Контраст текста на glass-login поверх яркого арта

У ITheme фон — снег/облака/светлое небо. `--mk-muted: #798397` с сайта на полупрозрачном стекле **нечитаем**.

В ITheme: `--mk-text: #e8eef5`, `--mk-muted: #b8c2d0`. При необходимости на labels login — лёгкий `text-shadow`. Проверять глазами на живой картинке, не на сером mock.

### 4. `backdrop-filter` на скроллящихся плашках = лаг

Blur на каждой KPI/карточке/`.table-wrap` при скролле work-area на боевом с темами — тяжёлый paint.

- **Можно:** blur на фиксированном `.mk-login-glass`.
- **Нельзя (массово):** blur на карточках дашборда, таблиц, form-card внутри скролла.
- Карточки — почти непрозрачный surface (`color-mix` surface+bg ~92%), без backdrop-filter.

### 5. Login — левее центра, не по центру дефолтом

Набор уже ставит `justify-content: flex-start` + `padding-left: calc(17.5vw + 24px)`. Не «чинить» центровкой на десктопе. На ≤760px — по центру (уже в CSS).

### 6. Проверка после порта

1. Открыть login каждой темы с картинкой — art виден, текст на glass читается, окно слева.
2. DevTools → Network: нет 404 на `*-2560.jpg` / `*-3840.jpg`.
3. Скролл дашборда / длинной таблицы на теме с art — без «мыла» и просадок FPS.
4. Сменить тему под пользователем → logout → login: `mk.theme:last` / `syncUser` отрабатывают.

### 7. Копии в проектах расходятся

DNS держит копию в `panel/static/mk-themes/` (с абсолютными `/mk-themes/img/…` и темой `gold`). Правки брендбука / новые темы — сначала **сюда** (Adm), потом точечно в копии проектов. Не править только копию и забывать канон.
