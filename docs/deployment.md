# Развёртывание KSC MCP и подключение клиентов

## 1. Соберите образ и перенесите его на сервер

Уточните архитектуру рабочего Linux-сервера командой `uname -m`. Для `x86_64`
выберите `linux/amd64`, для `aarch64` — `linux/arm64`. Пример ниже рассчитан на
сервер x86_64, в том числе при сборке на Mac с Apple Silicon.

В корне репозитория на машине сборки выполните:

```sh
docker context ls
docker buildx build --platform linux/amd64 --load -t ksc-mcp:0.1.0 .
docker image inspect ksc-mcp:0.1.0 --format '{{.Os}}/{{.Architecture}}'
docker save ksc-mcp:0.1.0 | gzip > ksc-mcp-0.1.0-linux-amd64.tar.gz
shasum -a 256 ksc-mcp-0.1.0-linux-amd64.tar.gz
```

Убедитесь, что выбран локальный Docker-контекст. При использовании OrbStack
можно явно добавить `--context orbstack` после `docker` в команды сборки.

Перенесите архив и `.env.example` на рабочий сервер согласованным способом.
Сверьте контрольную сумму архива там и загрузите образ в локальный Docker:

```sh
sha256sum ksc-mcp-0.1.0-linux-amd64.tar.gz
gzip -dc ksc-mcp-0.1.0-linux-amd64.tar.gz | docker load
docker image inspect ksc-mcp:0.1.0 --format '{{.Os}}/{{.Architecture}}'
```

Сборка использует зафиксированные зависимости из `uv.lock`. На рабочем сервере
достаточно установленного Docker, сетевого доступа к KSC и к клиентам MCP.

## 2. Задайте настройки KSC и запустите контейнер

На сервере создайте файл настроек рядом с архивом:

```sh
umask 077
cp .env.example .env
openssl rand -hex 32
```

Внесите в `.env` фактический адрес KSC, учётную запись с правами чтения
и сгенерированный токен MCP. Например:

```dotenv
KSC_URL=https://ksc.example.org:13299
KSC_USERNAME=ksc-reader
KSC_PASSWORD=<пароль учётной записи KSC>
KSC_INTERNAL=true
MCP_BEARER_TOKEN=<результат openssl rand -hex 32>
MCP_ALLOWED_HOSTS=["ksc-mcp.example.org","127.0.0.1","127.0.0.1:*","localhost","localhost:*"]
LOG_LEVEL=INFO
```

Для доменной учётной записи задайте `KSC_INTERNAL=false` и `KSC_DOMAIN`.
При авторизации через `KSC_TOKEN` удалите `KSC_USERNAME` и `KSC_PASSWORD`.
Для виртуального сервера добавьте `KSC_VIRTUAL_SERVER`. Если KSC использует
сертификат внутреннего УЦ, добавьте его PEM-файл к запуску контейнера через
`-e KSC_CA_FILE=/certs/ksc-ca.pem` и `-v /absolute/path/ksc-ca.pem:/certs/ksc-ca.pem:ro`.
Файл должен быть доступен для чтения UID 10001 внутри контейнера.

Пароль KSC и `MCP_BEARER_TOKEN` храните вне репозитория и передавайте только
на этапе запуска. Клиентам нужен только токен MCP. Для рабочего адреса замените
`ksc-mcp.example.org` в `MCP_ALLOWED_HOSTS` и примерах ниже своим DNS-именем.

Запустите контейнер с публикацией порта только на loopback рабочего сервера:

```sh
docker run -d --name ksc-mcp \
  --restart unless-stopped \
  --env-file .env \
  -p 127.0.0.1:8000:8000 \
  ksc-mcp:0.1.0

curl -fsS http://127.0.0.1:8000/healthz
docker logs --tail 30 ksc-mcp
```

Ответ `{"status":"ok"}` подтверждает готовность HTTP-сервера. Для проверки
самого KSC вызовите `get_ksc_server_info` из MCP-клиента (раздел 6).

## 3. Настройте сетевой доступ по HTTPS

Для удалённых клиентов настройте HTTPS на обратном прокси. Пример Nginx,
запущенного на том же Linux-хосте, где опубликован порт контейнера:

```nginx
server {
    listen 443 ssl;
    server_name ksc-mcp.example.org;
    ssl_certificate /etc/nginx/tls/ksc-mcp.pem;
    ssl_certificate_key /etc/nginx/tls/ksc-mcp.key;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }

    location /exports/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto https;
        access_log off;
    }
}
```

Укажите действительные пути сертификатов и ограничьте доступ к прокси вашей
рабочей сетью или VPN. В `/mcp`, `/healthz` и `/exports/` запросы должны попадать
в один экземпляр приложения. Для выдачи Excel-ссылок Uvicorn должен доверять
адресу непосредственного прокси, видимому из контейнера. Если адрес отличается
от `127.0.0.1`, передайте его через `-e FORWARDED_ALLOW_IPS=<адрес-прокси>` в
`docker run`. На Linux с обычной сетью Docker это часто адрес шлюза контейнера,
который можно узнать командой:

```sh
docker inspect ksc-mcp --format '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}'
```

После изменения параметров запуска пересоздайте контейнер. `MCP_ALLOWED_HOSTS`
должен включать внешний Host прокси. При использовании нестандартного порта
добавьте и вариант с портом. Для браузерного MCP-клиента с заголовком `Origin`
добавьте соответствующий доверенный origin в `MCP_ALLOWED_ORIGINS` (JSON-массив).

Проверьте доступность адреса с машины клиента:

```sh
curl -fsS https://ksc-mcp.example.org/healthz
```

Excel-ссылки действуют 10 минут, поэтому доступ к `/exports/` нужен также из
браузера пользователя. При перезапуске контейнера временные выгрузки исчезают.

## 4. Подключите OpenCode

Перед запуском OpenCode передайте ему `KSC_MCP_TOKEN` со значением
`MCP_BEARER_TOKEN` с сервера. Например, в интерактивной оболочке Bash или Zsh
прочтите токен без отображения ввода:

```sh
printf 'KSC MCP token: '
IFS= read -rs KSC_MCP_TOKEN
printf '\n'
export KSC_MCP_TOKEN
```

Узнайте свою версию командой `opencode --version`. Добавьте настройки в
`~/.config/opencode/opencode.json` или в `opencode.json` текущего проекта,
сохранив другие настройки файла.

Для OpenCode 2.x:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "ksc": {
        "type": "remote",
        "url": "https://ksc-mcp.example.org/mcp",
        "oauth": false,
        "headers": {
          "Authorization": "Bearer {env:KSC_MCP_TOKEN}"
        },
        "timeout": { "execution": 600000 }
      }
    }
  }
}
```

Для OpenCode 1.x:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "ksc": {
      "type": "remote",
      "url": "https://ksc-mcp.example.org/mcp",
      "enabled": true,
      "oauth": false,
      "headers": {
        "Authorization": "Bearer {env:KSC_MCP_TOKEN}"
      },
      "timeout": 600000
    }
  }
}
```

В той же оболочке проверьте подключение и запустите клиент:

```sh
opencode mcp list
opencode
```

Если OpenCode 2.x уже запущен как фоновый сервис, новые переменные окружения
терминала могут быть ему недоступны. Для запуска с текущим окружением используйте
`opencode --standalone`. Для проверки источников конфигурации используйте
`opencode debug config`, для применения изменений в работающем сервисе —
`opencode reload`. Проверьте сервер `ksc` в меню `/mcp` (1.x) или `/mcps` (2.x).

В локальном тесте с портом 8000 можно использовать URL
`http://127.0.0.1:8000/mcp`. При больших отчётах учитывайте длительность
вызовов инструментов и установленный таймаут в миллисекундах.

Документация: [OpenCode 2](https://opencode.ai/docs/mcp-servers/),
[OpenCode 1](https://opencode.ai/v1/docs/mcp-servers/),
[переменные окружения](https://opencode.ai/docs/config/).

## 5. Подключите SourceCraft Code Assistant

### Актуальный плагин для VS Code

Откройте настройки AI в агентском чате, раздел «MCP-серверы». Выберите
проектный или глобальный MCP. В открывшийся файл добавьте конфигурацию KSC
по синтаксису OpenCode (раздел 4, с учётом версии движка плагина).
Сохраните файл, примените настройки и проверьте статус сервера в меню MCP.
При использовании `{env:KSC_MCP_TOKEN}` переменная должна быть доступна
процессу IDE при старте. При необходимости укажите токен в приватной
глобальной конфигурации.

[Документация актуального плагина](https://sourcecraft.dev/portal/docs/ru/sourcecraft/operations/agent/vscode-customization).

### Предыдущий Code Assistant для VS Code

Если редактор MCP использует объект `mcpServers`, откройте его глобальный
`mcp_settings.json` через настройки Code Assistant, либо приватный проектный
`.codeassistant/mcp.json`. Добавьте следующий сервер:

```json
{
  "mcpServers": {
    "ksc": {
      "type": "streamable-http",
      "url": "https://ksc-mcp.example.org/mcp",
      "headers": {
        "Authorization": "Bearer <MCP_BEARER_TOKEN>"
      },
      "disabled": false
    }
  }
}
```

Замените заполнитель токеном из `.env` сервера. Храните эту конфигурацию
локально вне Git. Включите сервер в меню MCP и убедитесь, что инструменты
появились в списке.

[Документация MCP для Code Assistant](https://sourcecraft.dev/portal/docs/ru/code-assistant/operations/agent/mcp/using-mcp-in-ca).

## 6. Проверьте подключение к KSC

В агентском чате попробуйте последовательно следующие запросы:

- «Вызови `get_ksc_server_info`, покажи версию и имя сервера KSC».
- «Покажи список групп администрирования KSC».
- «Найди хост `srv-01.example.org`. Покажи ОС, конфигурацию оборудования,
  применяемые политики и работающие задачи» (укажите реальное имя хоста).
- «Покажи состояние endpoint-защиты серверов в группе, выдели устаревшие базы
  и проблемы защиты, выгрузи отчёт в Excel».
- «Покажи распределение версий MULTIFACTOR и RT EDR по группе и выгрузи в Excel».

Если `get_ksc_server_info` возвращает ошибку, проверьте доступность KSC из
контейнера, сертификат KSC и права сервисной учётной записи. Если клиент
получает HTTP 401 от MCP, проверьте заголовок `Authorization`. При HTTP 421
проверьте `MCP_ALLOWED_HOSTS`. Для диагностики просмотрите JSON-логи
`docker logs --tail 100 ksc-mcp` и найдите запись по `request_id`.
