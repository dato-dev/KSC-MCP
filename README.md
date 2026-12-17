# KSC MCP

MCP-сервер для инвентаризации и мониторинга устройств в Kaspersky Security Center 15.
FastAPI обслуживает Streamable HTTP на `/mcp`. Каждый вызов инструмента читает данные
напрямую из KSC. Сервер работает без внешних хранилищ и фоновых задач.

## Запуск

Скопируйте `.env.example` в `.env`. Укажите адрес KSC Open API, обычно
`https://<имя-KSC>:13299`, и учётную запись с правами чтения нужных разделов KSC.
Для внутренней учётной записи оставьте `KSC_INTERNAL=true`. Для доменной используйте
`KSC_INTERNAL=false` и `KSC_DOMAIN`. Вариант с `KSC_TOKEN` используется вместо
`KSC_USERNAME` и `KSC_PASSWORD`. Имя виртуального сервера задаётся в
`KSC_VIRTUAL_SERVER`.

Для сертификата от внутреннего центра сертификации задайте `KSC_CA_FILE` с путём
к PEM-файлу. Имя в `KSC_URL` должно совпадать с именем в сертификате. Для доступа
к MCP создайте отдельный `MCP_BEARER_TOKEN` командой `openssl rand -hex 32`.

```sh
uv sync --locked
uv run ksc-mcp
```

Сборка и запуск в Docker

```sh
docker build -t ksc-mcp .
docker run --rm --env-file .env -p 127.0.0.1:8000:8000 ksc-mcp
```

Если нужен внутренний CA, укажите путь внутри контейнера через
`-e KSC_CA_FILE=/certs/ksc-ca.pem` и добавьте
`-v /absolute/path/ksc-ca.pem:/certs/ksc-ca.pem:ro`. Файл должен быть доступен
на чтение пользователю контейнера с UID `10001`.

В MCP-клиенте укажите `http://127.0.0.1:8000/mcp`, транспорт Streamable HTTP и
заголовок `Authorization: Bearer <MCP_BEARER_TOKEN>`. Для сетевого доступа
завершайте TLS на обратном прокси и внесите его внешний `Host` в
`MCP_ALLOWED_HOSTS` в виде JSON-массива. Для браузерного клиента также задайте
доверенный `Origin` через `MCP_ALLOWED_ORIGINS`. `GET /healthz` проверяет
доступность процесса без запроса к KSC.

## Логи

`uv run ksc-mcp` и Docker пишут по одному JSON-объекту на строку в `stderr`.
Сообщения на английском. Время, уровень и сообщение находятся в `record`,
поля событий — в `record.extra`.

- `LOG_LEVEL=INFO` по умолчанию. В логе видны HTTP-статус, имя инструмента,
  длительность и ошибки KSC.
- `LOG_LEVEL=DEBUG` включает успешные вызовы KSC и запросы к `/healthz`.
- `request_id` связывает HTTP-запрос, вызов MCP и обращения к KSC. Клиент
  получает его в заголовке `X-Request-ID`. `ksc_request_id` совпадает с
  идентификатором в заголовке `X-KSC-RequestId` на стороне KSC.

В записях используются только служебные поля. Токены, пароли, аргументы
инструментов и содержимое ответов KSC не записываются.

## Инструменты

| Что спросить | Инструменты |
| --- | --- |
| Какая версия Сервера администрирования KSC? | `get_ksc_server_info` |
| Где находится `srv-01` и какие устройства в его группе? | `search_hosts`, `list_groups`, `get_host` |
| Какие ОС, процессоры, модули памяти и диски видит KSC? | `get_host`, `list_host_hardware` |
| Какие политики действуют на эту группу и какие профили активны на хосте? | `list_group_policies`, `list_host_policy_profiles` |
| Какие локальные задачи запущены на хосте и как идёт выполнение групповых задач? | `list_host_tasks`, `list_group_tasks` |
| Какие уязвимости KSC зарегистрировал на хосте? | `list_host_vulnerabilities` |
| Какие версии Мультифактора или RT EDR установлены? | `list_host_software` с запросом `Мультифактор` или `RT EDR` |
| Какие версии управляемых продуктов и их компонентов известны KSC? | `list_host_ksc_products`, `list_host_ksc_components` |

Начните с `search_hosts`, чтобы получить внутренний `KLHST_WKS_HOSTNAME`
для аргумента `host_id`. При совпадении имён уточните FQDN или группу.
Для следующей страницы передайте `next_offset` как `offset` с теми же
фильтрами. Размер страницы ограничен 100 записями. Каждая страница отражает
новый запрос к KSC.

## Проверки

```sh
uv run ruff check .
uv run ruff format --check src tests
uv run ty check
uv run pytest -q
```

Тесты имитируют ответы KSC по HTTP и вызывают инструменты через MCP.
Карта методов и предположения для проверки на стенде собраны в
[исследовании KSC Open API](docs/ksc-api.md).
