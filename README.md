# VLESS Public Aggregator

Лёгкий агрегатор **публичных VLESS-подписок** на базе GitHub Actions (без VPS и внешних Python-зависимостей).
GitHub Actions каждые 6 часов собирает актуальные ссылки, удаляет дубликаты, проверяет TCP-доступность серверов и публикует готовые файлы подписки прямо в репозитории.

## Что делает скрипт

- Параллельно скачивает источники из `config/sources.txt` (поддерживаются обычный текст, стандартный и URL-safe Base64, есть автоповтор при сетевом сбое).
- Извлекает только `vless://`-ссылки.
- Отбрасывает битые URI, `localhost`, приватные и зарезервированные IP-адреса.
- Удаляет дубликаты **по смыслу** (`uuid + host + port + query`), игнорируя различия в `#remark` и порядке параметров.
- Проверяет TCP-доступность (и при флаге `--check-tls` — TLS-рукопожатие для `security=tls`), сортирует узлы по задержке.
- Публикует `public/vless.txt`, `public/sub.txt` (Base64) и `public/status.json`.

> **Важно:** TCP/TLS-проверка подтверждает доступность узла, но не гарантирует полноценную работу VLESS/Reality-туннеля. Публичные серверы управляются третьими лицами — не используйте их для банков, паролей и конфиденциального трафика.

## Ссылки подписки для Happ / v2rayN / v2rayNG

После публикации в репозиторий `valentinovgpt/VPN-VLESS`:

- **Base64-подписка (рекомендуется для Happ):**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/sub.txt`
- **Обычный список VLESS:**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/vless.txt`
- **Отчёт о последнем обновлении:**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/status.json`

## Локальный запуск (Windows 11)

Требуется Python 3.10+ (внешние пакеты не нужны).

```powershell
python -m unittest discover -s tests -v
python collector.py
```

Дополнительные опции:

```powershell
# Пропустить TCP-проверку (опубликовать все синтаксически валидные ссылки)
python collector.py --no-tcp-check

# Проверять ещё и TLS-рукопожатие для security=tls
python collector.py --check-tls

# Ограничить число кандидатов и итоговых узлов
python collector.py --timeout 3.0 --workers 40 --max-candidates 500 --max-nodes 100
```

## Публикация на GitHub

1. Убедитесь, что создан публичный репозиторий `https://github.com/valentinovgpt/VPN-VLESS`.
2. В папке проекта выполните:

   ```powershell
   .\publish.ps1
   ```

3. На GitHub откройте вкладку **Actions** → **Update VLESS subscriptions** → **Run workflow**.

Дальше GitHub Actions будет автоматически обновлять `public/` каждые 6 часов.

## Управление источниками

Редактируйте `config/sources.txt` (по одному URL в строке, `#` — комментарий). Если один источник недоступен, он пропускается. Если недоступны все источники, предыдущие файлы в `public/` не перезаписываются.

## Структура проекта

- `collector.py` — сборщик, валидатор, дедупликация и проверка узлов.
- `config/sources.txt` — список публичных источников VLESS.
- `tests/test_collector.py` — юнит-тесты.
- `.github/workflows/update.yml` — автоматическое обновление по расписанию.
- `publish.ps1` — скрипт первичной/повторной отправки проекта в GitHub.
- `public/` — сгенерированные файлы подписки (`sub.txt`, `vless.txt`, `status.json`).
