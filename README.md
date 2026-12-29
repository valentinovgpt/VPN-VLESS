# VLESS Public Aggregator (Top-20 Stable)

Лёгкий агрегатор **публичных VLESS-подписок** на базе GitHub Actions (без VPS и внешних Python-зависимостей).
GitHub Actions каждые **3 часа** собирает публичные VLESS-конфиги, проводит многораундовый замер стабильности и публикует **20 самых стабильных узлов без обрывов**.

## Как отбираются 20 самых стабильных узлов

1. Параллельная загрузка источников из `config/sources.txt` (поддерживаются обычный текст, стандартный и URL-safe Base64, автоповтор при сетевом сбое).
2. Фильтрация битых URI, `localhost`, приватных и зарезервированных IP, семантическая дедупликация по `(uuid, host, port, query)`.
3. **Многораундовый замер (3 раунда с паузой 1.5 сек):**
   - узел должен успешно ответить во всех **3/3** раундах (0% потерь);
   - считаются медианный пинг (`median_ms`) и разброс/джиттер (`jitter_ms = max - min`).
4. **История аптайма (`public/history.json`):**
   - между запусками сохраняется обезличенная история по SHA-256 хэшу узла (без хранения UUID или ключей);
   - узлы с высоким процентом аптайма и длинной серией успешных проверок (`streak`) получают приоритет, а нестабильные со скачками пинга или обрывами вытесняются.
5. В `public/vless.txt` и `public/sub.txt` попадают ровно **20 лучших узлов**.

> **Важно:** TCP/TLS-проверка подтверждает доступность и стабильность отклика узла, но не гарантирует полноценную работу VLESS/Reality-туннеля. Публичные серверы управляются третьими лицами — не используйте их для банков, паролей и конфиденциального трафика.

## Ссылки подписки для Happ / v2rayN / v2rayNG

- **Base64-подписка (рекомендуется для Happ):**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/sub.txt`
- **Обычный список VLESS (топ-20):**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/vless.txt`
- **Отчёт с пингами, джиттером и аптаймом:**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/status.json`

## Локальный запуск (Windows 11)

Требуется Python 3.10+ (внешние пакеты не нужны).

```powershell
python -m unittest discover -s tests -v
python collector.py
```

Дополнительные опции:

```powershell
# Настроить число раундов, паузу и лимит узлов
python collector.py --timeout 2.5 --rounds 3 --round-delay 1.5 --max-nodes 20

# Проверять ещё и TLS-рукопожатие для security=tls
python collector.py --check-tls
```

## Структура проекта

- `collector.py` — сборщик, валидатор, многораундовый замер и расчёт рейтинга стабильности.
- `config/sources.txt` — список публичных источников VLESS.
- `tests/test_collector.py` — юнит-тесты.
- `.github/workflows/update.yml` — автоматическое обновление каждые 3 часа и при изменении конфига/кода.
- `public/` — сгенерированные файлы подписки (`sub.txt`, `vless.txt`, `status.json`, `history.json`).
