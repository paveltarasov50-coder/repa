# Установка Mikrocata

Эта инструкция рассчитана на `Linux/VPS`, где сервис будет работать постоянно в двух процессах:

- `API` на `FastAPI`
- `worker`, который читает `Suricata eve.json` и применяет блокировки в `MikroTik`

## 1. Требования

Перед установкой убедитесь, что есть:

- `Python 3.12+`
- доступ к `Suricata eve.json`
- доступ к `MikroTik API` на порту `8728` или `8729`
- права на создание systemd-сервисов

Проверить Python:

```bash
python3 --version
```

## 2. Подготовка каталога

Создайте рабочую директорию и скопируйте проект:

```bash
sudo mkdir -p /opt/mikrocata
sudo chown $USER:$USER /opt/mikrocata
cd /opt/mikrocata
git clone <your-repo-url> .
```

Если проект уже загружен на сервер, просто перейдите в каталог:

```bash
cd /opt/mikrocata
```

## 2.1. Установка из GitHub

Если проект хранится на GitHub, базовый сценарий такой:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip

sudo mkdir -p /opt/mikrocata
sudo chown $USER:$USER /opt/mikrocata
cd /opt/mikrocata

git clone https://github.com/<owner>/<repo>.git .
```

Пример обновления уже установленного проекта из GitHub:

```bash
cd /opt/mikrocata
git pull
source .venv/bin/activate
python -m pip install -r requirements.txt
sudo systemctl restart mikrocata-api
sudo systemctl restart mikrocata-worker
```

Если репозиторий приватный, используйте один из двух вариантов:

- `git clone git@github.com:<owner>/<repo>.git .`
- `git clone https://<token>@github.com/<owner>/<repo>.git .`

Для приватного репозитория через `SSH` убедитесь, что ключ уже добавлен в `GitHub`.

## 3. Установка зависимостей

Рекомендуемый вариант через виртуальное окружение:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 3.1. Установка через Docker

Если хотите запускать сервис в контейнерах, этот проект уже подготовлен для `docker compose`.

Что используется:

- [Dockerfile](/c:/Git/Mikrotik_Suricata/Dockerfile) для общего образа приложения
- [docker-compose.yml](/c:/Git/Mikrotik_Suricata/docker-compose.yml) для двух сервисов:
  `mikrocata-api` и `mikrocata-worker`

Установите Docker и Compose plugin:

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-plugin
sudo systemctl enable --now docker
```

Проверьте:

```bash
docker --version
docker compose version
```

Создайте `.env`:

```bash
cp .env.example .env
```

Для Docker особенно важно:

```env
APP_HOST=0.0.0.0
APP_PORT=8080

MIKROTIK_ENABLED=true
MIKROTIK_HOST=192.168.10.1
MIKROTIK_USERNAME=mikrocata2selks
MIKROTIK_PASSWORD=your_real_password

TELEGRAM_ENABLED=true
TELEGRAM_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
```

Если путь с логами `Suricata` на хосте стандартный, можно запускать сразу:

```bash
docker compose up -d --build
```

Если путь другой, перед запуском задайте его:

```bash
export SURICATA_HOST_LOG_DIR=/your/path/to/suricata/logs
docker compose up -d --build
```

Что пробрасывается:

- `./data -> /app/data` для `SQLite`, состояния и рабочих файлов
- `${SURICATA_HOST_LOG_DIR} -> /suricata-logs:ro` только на чтение

Проверка контейнеров:

```bash
docker compose ps
docker compose logs -f mikrocata-api
docker compose logs -f mikrocata-worker
```

Проверка API:

```bash
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/status
```

Остановка:

```bash
docker compose down
```

Обновление из GitHub при Docker-установке:

```bash
cd /opt/mikrocata
git pull
docker compose up -d --build
```

Если хотите запускать Docker без `root`:

```bash
sudo usermod -aG docker $USER
newgrp docker
```

## 4. Настройка `.env`

Создайте рабочий файл конфигурации:

```bash
cp .env.example .env
```

Минимально нужно заполнить:

```env
APP_ENV=production
APP_DEBUG=false
APP_HOST=0.0.0.0
APP_PORT=8080

MIKROTIK_ENABLED=true
MIKROTIK_HOST=192.168.10.1
MIKROTIK_USERNAME=mikrocata2selks
MIKROTIK_PASSWORD=your_real_password
MIKROTIK_PORT=8728
MIKROTIK_USE_SSL=false
MIKROTIK_BLOCK_LIST_NAME=Suricata

TELEGRAM_ENABLED=true
TELEGRAM_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id

SURICATA_LOG_DIRECTORY=/opt/SELKS/docker/containers-data/suricata/logs
SURICATA_EVE_JSON_FILENAME=eve.json
SURICATA_IGNORE_FILE=./data/ignore.rules
SURICATA_LISTEN_INTERFACES=["tzsp0"]
SURICATA_SEVERITY_LEVELS=[1,2]
```

Если Telegram пока не нужен:

```env
TELEGRAM_ENABLED=false
```

## 5. Проверка вручную

Сначала полезно убедиться, что сервис стартует без `systemd`.

Запуск API:

```bash
source /opt/mikrocata/.venv/bin/activate
python main.py
```

Во втором терминале запуск worker:

```bash
source /opt/mikrocata/.venv/bin/activate
python worker.py
```

Проверка API:

```bash
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/status
```

Если все хорошо, можно переходить к постоянным сервисам.

## 6. Создание пользователя сервиса

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mikrocata
sudo chown -R mikrocata:mikrocata /opt/mikrocata
```

Если вы используете виртуальное окружение в `/opt/mikrocata/.venv`, лучше сразу поправить `ExecStart` в unit-файлах на интерпретатор из venv:

```bash
/opt/mikrocata/.venv/bin/python
```

## 7. Установка systemd unit-файлов

Скопируйте сервисы:

```bash
sudo cp mikrocata-api.service /etc/systemd/system/
sudo cp mikrocata-worker.service /etc/systemd/system/
```

Если используете venv, откройте оба файла и замените:

```ini
ExecStart=/usr/bin/python3 /opt/mikrocata/main.py
```

на:

```ini
ExecStart=/opt/mikrocata/.venv/bin/python /opt/mikrocata/main.py
```

И аналогично для `worker.py`.

Затем перечитайте конфигурацию `systemd`:

```bash
sudo systemctl daemon-reload
```

## 8. Запуск сервисов

```bash
sudo systemctl enable --now mikrocata-api
sudo systemctl enable --now mikrocata-worker
```

Проверка статуса:

```bash
sudo systemctl status mikrocata-api
sudo systemctl status mikrocata-worker
```

Просмотр логов:

```bash
journalctl -u mikrocata-api -f
journalctl -u mikrocata-worker -f
```

## 9. Проверка после запуска

Проверьте:

- API отвечает на `GET /health`
- `GET /status` не возвращает ошибку
- worker видит файл `eve.json`
- роутер `MikroTik` доступен по API
- при тестовом событии появляется запись в `blocked-ips`

Примеры:

```bash
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/status
curl http://127.0.0.1:8080/blocked-ips
```

## 10. Тесты

Локально в каталоге проекта:

```bash
source .venv/bin/activate
python -m pytest tests -q
```

## 11. Частые проблемы

`worker` не видит `eve.json`

- проверьте `SURICATA_LOG_DIRECTORY`
- проверьте права на чтение лога
- проверьте, что файл реально обновляется

`MikroTik` не принимает соединение

- проверьте `MIKROTIK_HOST`
- проверьте API-порт `8728/8729`
- проверьте логин и пароль
- проверьте, включен ли API/API-SSL на роутере

`Telegram` не отправляет сообщения

- проверьте `TELEGRAM_TOKEN`
- проверьте `TELEGRAM_CHAT_ID`
- временно выставьте `APP_DEBUG=true`

`systemd` сервис падает сразу после старта

- проверьте путь в `ExecStart`
- проверьте наличие `.env`
- проверьте, что установлен нужный Python
- посмотрите `journalctl -u mikrocata-api -f` или `journalctl -u mikrocata-worker -f`

`docker compose` контейнер не видит `eve.json`

- проверьте `SURICATA_HOST_LOG_DIR`
- проверьте, что каталог реально существует на хосте
- проверьте, что в контейнер он смонтирован как `/suricata-logs`
- проверьте права на чтение

`docker compose` сервис стартует, но БД пустая после перезапуска

- проверьте, что используется bind mount `./data:/app/data`
- не храните `SQLite` только внутри слоя контейнера

## 12. Что стоит сделать сразу после установки

- заменить все тестовые или старые секреты
- ограничить доступ к API через firewall или reverse proxy
- настроить резервное копирование каталога `data/`
- проверить whitelist и ignore rules перед боевым запуском
