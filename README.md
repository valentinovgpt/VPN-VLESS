# VLESS Public Aggregator (Top-20 Xray-Verified)

Агрегатор **публичных VLESS-подписок** на базе GitHub Actions + **Xray-core** (без VPS и внешних Python-зависимостей).
GitHub Actions каждые **3 часа** собирает публичные VLESS-конфиги, пропускает через каждый узел **3 реальных HTTPS-запроса через Xray-core** и публикует **20 самых стабильных рабочих серверов**.

## Как отбираются 20 самых стабильных узлов

1. Параллельная загрузка источников из `config/sources.txt` (обычный текст, стандартный и URL-safe Base64).
2. Фильтрация битых URI, приватных IP, `security=none` и перегруженных бесплатных `*.workers.dev` / `*.pages.dev`, семантическая дедупликация по `(uuid, host, port, query)`.
3. **Реальная сквозная проверка через Xray-core (3 раунда с паузой 1.5 сек):**
   - через сам VLESS-туннель (включая Reality/TLS, UUID, SNI, транспорт) отправляются реальные HTTPS-запросы `generate_204`;
   - узел обязан пройти все **3/3** запроса без обрывов;
   - измеряются реальный медианный пинг туннеля (`median_ms`) и джиттер (`jitter_ms`).
4. **История аптайма (`public/history.json`) + разнообразие серверов:**
   - между запусками сохраняется обезличенная история по SHA-256 хэшу (`uptime_pct`, `streak`);
   - приоритет у `VLESS + Reality` и узлов с высоким аптаймом;
   - не более **1 узла на один IP/хост** в итоговом топ-20.

> **Важно:** Публичные серверы управляются третьими лицами — не используйте их для банков, паролей и конфиденциального трафика.

## Ссылки подписки для Happ / v2rayN / v2rayNG

- **Base64-подписка (рекомендуется для Happ):**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/sub.txt`
- **Обычный список VLESS (топ-20):**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/vless.txt`
- **Отчёт с реальными пингами Xray, джиттером и аптаймом:**
  `https://raw.githubusercontent.com/valentinovgpt/VPN-VLESS/main/public/status.json`

## Локальный запуск

```powershell
python -m unittest discover -s tests -v
# С реальным Xray-core (рекомендуется):
python collector.py --xray-bin xray.exe --rounds 3 --max-nodes 20
# Без Xray-core (fallback TCP-проверка):
python collector.py --rounds 3 --max-nodes 20
```
