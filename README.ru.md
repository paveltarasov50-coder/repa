# Mikrocata

`Mikrocata` это внутренний Python-сервис, который отслеживает `Suricata eve.json`, блокирует подозрительные IP-адреса на `MikroTik`, хранит состояние в `SQLite` и предоставляет небольшой `REST API` для контроля и мониторинга.

Английская версия: [README.md](/c:/Git/Mikrotik_Suricata/README.md)
Инструкция по установке: [INSTALL.ru.md](/c:/Git/Mikrotik_Suricata/INSTALL.ru.md)
Docker-запуск: описан в [INSTALL.ru.md](/c:/Git/Mikrotik_Suricata/INSTALL.ru.md)

## Что изменилось

В репозитории появилась новая архитектура в каталоге [mikrocata](/c:/Git/Mikrotik_Suricata/mikrocata):

- `API` на `FastAPI`
- отдельный `worker` для чтения логов и применения блокировок
- `SQLite` для `blocked_ips`, `alert_events`, `app_state`, `ignore_rules`
- конфигурация через `.env`
- сохранены Telegram-уведомления из старого монолита
- добавено обнаружение перезагрузки роутера с автоматическим восстановлением блокировок

- [main.py](/c:/Git/Mikrotik_Suricata/main.py)
- [worker.py](/c:/Git/Mikrotik_Suricata/worker.py)

## Быстрый старт

1. Установить зависимости:

```bash
python -m pip install -r requirements.txt
```

2. Скопировать шаблон окружения и заполнить своими значениями:

```bash
cp .env.example .env
```

3. Запустить API:

```bash
python main.py
```

4. Во втором процессе запустить worker:

```bash
python worker.py
```

## API

- `GET /health`
- `GET /status`
- `GET /blocked-ips`
- `POST /blocked-ips`
- `DELETE /blocked-ips/{ip_address}`
- `GET /alerts`
- `POST /reload-config`
- `POST /worker/resync`

После запуска API интерактивная документация доступна по адресу `/docs`.

## Конфигурация

Список доступных переменных окружения описан в [.env.example](/c:/Git/Mikrotik_Suricata/.env.example).

Основные группы:

- `APP_*`: хост/порт API, путь к БД, директория состояния, логирование
- `WORKER_*`: polling, поведение на старте, проверка reboot роутера
- `MIKROTIK_*`: подключение к роутеру и имя firewall list
- `TELEGRAM_*`: токен бота и `chat_id`
- `SURICATA_*`: путь к `eve.json`, ignore-файл, интерфейсы, уровни severity
- `SECURITY_*`: whitelist, IPv6, формат времени в комментариях

## Тесты

```bash
python -m pytest tests -q
```

Сейчас тестами покрыты:

- whitelist и ignore matching
- дедупликация событий
- форматирование Telegram-сообщений
- worker pipeline и запись состояния
- поведение при повторном алерте
- восстановление после reboot роутера

## Замечания

- В присланном монолитном исходнике были живые на вид секреты `MikroTik` и `Telegram`. Перед реальным использованием их нужно заменить.
- Для работы worker нужен доступ к пути с логами Suricata и к API MikroTik.
