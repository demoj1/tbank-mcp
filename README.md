# T-Bank MCP — read-only fork

Форк [icyberdeveloper/tbank-mcp](https://github.com/icyberdeveloper/tbank-mcp),
основан на `e60601e46fbe58d69c84dd519fcc01fb406fbd2b`.
Неофициальный клиент мобильного API Т-Банка. Только чтение банковских данных.

## Что осталось

19 инструментов: `session_status`, `keepalive`, `push_unread_count`,
`list_accounts`, `list_operations`, `spending_categories`, `operations_histogram`,
`get_data`, `list_cards`, `card_limits`, `card_operations`, `account_requisites`,
`documents`, `bank_documents`, `insurance_policies`, `invest_accounts`,
`invest_portfolio`, `invest_operations`, `invest_securities`.

`get_data(section="help")` показывает доступные разделы: долги, выписки,
подписки, выставленные счета, профиль и другие банковские данные.
Карты показываются с маскированными номерами; получения CVV/PIN нет.

## Что удалено

- Переводы, оплаты, подтверждения платежей и код подписи платёжных запросов.
- Покупки, корзины, бронирования, возвраты и отмены заказов.
- Мессенджер, включая отправку сообщений и отметку о прочтении.
- Вход по SMS/паролю/PIN через MCP, браузерный checkout, платёжный UI и инструкции к ним.
- Загрузка шаблонов API из сохранённой сессии, перенаправления HTTP и туннель.

## Граница read-only

Два уровня: закрытый список инструментов MCP и белый список метода/хоста/пути
перед HTTP-запросом. Новые маршруты запрещены по умолчанию. Подстановка пути
разрешена только для документов и профиля с валидным ID контакта.
GET сам по себе не считается безопасным.

Исключения: локальный вход, обновление/продление сессии и запись файла сессии.
`contact/list` и `promocodes` используют POST для чтения. Учётные данные банка
сами по себе **не ограничены чтением**: ограничение обеспечивается кодом форка,
а не правами токена на стороне банка. Другой процесс с доступом к токену или
изменение исходников выходит за эту границу.

Сервера Codex и Gemini используют блокировку файла на время вызова инструмента,
чтобы не обновлять один refresh token одновременно. Поддерживается Linux.

## Установка и вход

```sh
git clone https://github.com/demoj1/tbank-mcp.git
cd tbank-mcp
uv sync --frozen
.venv/bin/tbank-mcp-login +79991234567
```

Телефон замени своим. SMS/TOTP, пароль и PIN вводи в своём терминале;
они не должны проходить через чат агента. Сессия сохраняется с правами `0600`
в `~/.local/share/tbank-mcp/session.json`. Другой путь задаётся через `TBANK_SESSION`.
Пароль и PIN не сохраняются. Сервер перечитывает сессию перед каждым вызовом.

## Codex

Добавь в `~/.codex/config.toml` (замени абсолютный путь своим):

```toml
[mcp_servers.tbank_readonly]
command = "/absolute/path/tbank-mcp/.venv/bin/tbank-mcp"
startup_timeout_sec = 20
tool_timeout_sec = 120
```

## Gemini

Добавь в `mcpServers` файла `~/.gemini/settings.json`:

```json
{
  "tbank_readonly": {
    "command": "/absolute/path/tbank-mcp/.venv/bin/tbank-mcp",
    "timeout": 120000
  }
}
```

Если твой Gemini-хост использует `~/.gemini/config/mcp_config.json`, добавь
такую же запись туда. Перезапусти MCP-клиент после изменения конфигурации.
Автообновления upstream нет; перед обновлением проверяй diff и тесты.

## Проверки

```sh
uv run --frozen python tests/run_all.py
```

Тесты работают на фиктивных данных без доступа к банку. Живую совместимость API
можно проверить только после локальной авторизации. Неофициальные API могут меняться.

Лицензия MIT; авторство исходного проекта сохранено в LICENSE.
