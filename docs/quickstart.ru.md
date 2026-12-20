# Быстрый старт с iEX Authenticator PHP SDK

Для версии 1.0 нужен 64-разрядный PHP 8.5 с расширениями Hash, Intl, PCRE и Random.
Если вы обновляете SDK с v0.1.0, сначала прочитайте [руководство по переходу](migration.md).

## Установка из GitHub

Убедитесь, что у Git есть доступ к приватному репозиторию. В каталоге приложения выполните

```sh
composer config repositories.iex-authenticator git https://github.com/iexexchanger/authenticator-php.git
composer require 'iexexchanger/authenticator-php:^1.0'
```

Чтобы проверить примеры в отдельной копии исходников SDK, выполните в её корне
`composer install`, затем `composer examples`.

## Подключение устройства

```php
<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require __DIR__ . '/vendor/autoload.php';

$totp = Authenticator::totp();
$registration = $totp->enroll(
    issuer: 'Example',
    accountName: 'demo@example.test',
);

$manualKey = $registration->secret->revealBase32();
$setupUri = $registration->uri;
```

`Authenticator::totp()` сразу готов к работе. По умолчанию выбран профиль iEX с SHA-256,
восемью цифрами, периодом 30 секунд и ключом ровно 32 байта. Для шестизначных кодов
с SHA-1 и периодом 30 секунд используйте `Authenticator::totp(TotpProfile::compatible())`.
Класс `TotpProfile` находится в пространстве имён `IEXExchanger\Authenticator\Profile`.
Для своего набора параметров создайте [профиль явно](../README.md#choose-a-profile).
Проверить выбранные настройки можно через `$totp->profile()` до создания ключа.

Вызов `enroll()` каждый раз создаёт новый ключ. Для подтверждения первого кода используйте
тот же ключ, который вы показали пользователю. Приложение само хранит ключ и профиль.
Исключите секрет, URI, QR-изображение и коды из журналов.

В новой версии SDK можно передать в `enroll()` именованный аргумент
`searchDomain: 'login.example.test'`. Можно использовать кириллицу. Укажите только домен, без протокола, пути и порта.
В QR появится параметр `iex_domain`. Его увидит любой, кто прочитает QR.
iEX Authenticator использует домен для поиска и скрывает его в списке кодов.

Для зашифрованного QR в версии 1.0 нужен PHP Sodium. См. [пример](../examples/encrypted-enrollment.php).
Передайте ключ настройки отдельно от картинки по защищённому каналу. На подтверждение первого кода
отведите пять минут. Сервис должен проверить срок и принять регистрацию только один раз.
Не записывайте картинку и ключ в журнал.
Для клиентов без поддержки этого поля пропустите аргумент.

Для PNG вызовите `Authenticator::qr()->renderPng($setupUri)`. В приложении для этого
нужны `bacon/bacon-qr-code:^3.1`, GD с поддержкой PNG, Ctype и Iconv.

## Проверка кода

В отдельном запросе возьмите ключ и последний принятый шаг из защищённого хранилища
приложения. Время передайте в секундах Unix. Код оставьте строкой, чтобы сохранить
нули в начале.

```php
use IEXExchanger\Authenticator\Authenticator;

$secret = Authenticator::secrets()->fromBase32($storedBase32);

$match = Authenticator::totp()->verify(
    secret: $secret,
    code: $submittedCode,
    unixSeconds: $unixSeconds,
    lastAcceptedStep: $lastAcceptedStep,
);

if ($match === null) {
    return null;
}

return $match->matchedStep;
```

Без предыдущего шага передавайте `null`. Нулевой шаг допустим. При совпадении доступны
`matchedStep` и `offsetSteps`. До выдачи доступа приложение должно атомарно проверить,
что шаг ещё не использован, и принять его. SDK не сохраняет историю запросов.

Для HOTP вызывайте `Authenticator::hotp()->verify()` с `expectedCounter` и при необходимости
с `lookAhead` от 0 до 10. Если ожидали позицию 3, а совпадение нашли на позиции 5,
`nextCounter` будет равен 6. Новый счётчик сохраняет приложение.

## Импорт и подтверждение операций

- `$totp->import($uri)` восстанавливает существующую регистрацию и проверяет соответствие выбранному профилю. Этот метод есть у всех шести модулей.
- `Authenticator::enrollmentUris()->parse($uri)` позволяет прочитать неизвестный формат из числа поддерживаемых. Для списка используйте `parseBatch($uris)`. Приложение проверяет принадлежность регистрации нужному пользователю и сервису.
- `Authenticator::ocra()->verify()` принимает исходный восьмизначный вопрос и ответ. У обоих значений важны начальные нули.
- Для iEX Scan сохраните точную строку из `revealPayload()`. При проверке передайте её, ключ, ожидаемый идентификатор сервиса, ответ и текущее время в `Authenticator::scan()->verify()`. С момента `expiresAt` запрос недействителен.

OCRA и Scan возвращают `bool`. Приложение отвечает за однократное принятие запроса и выполнение операции.

[Список методов](../README.md#operations-by-public-method) · [Примеры](../examples/README.md)
