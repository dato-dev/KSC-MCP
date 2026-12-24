# Возможности KSC Open API 15

Open API принимает JSON по HTTPS, обычно на порту 13299. MCP открывает
авторизованную сессию на один вызов инструмента и закрывает её по окончании.
Для выборок используются серверные курсоры с коротким сроком жизни. В ответах
преобразуются типизированные контейнеры KSC, а ошибки проверяются и по статусу
HTTP, и по `PxgError`. [Протокол и примеры JSON](https://support.kaspersky.com/help/KSC/15/KSCAPI/index.html)

| Данные | API KSC 15 |
| --- | --- |
| Хосты, группы, версия KSC | `HostGroup.FindHosts`, `FindGroups`, `GetHostInfo`, `GetStaticInfo`. [HostGroup](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00519.html) |
| ОС и ядро | `HostGroup.FindHosts` и `GetHostInfo` возвращают [атрибуты платформы, сборки и версии](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00011.html). На [Linux (тип 6)](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00276.html) два поля версии кодируют четыре числа. [Правило распаковки в документации 15.4](https://support.kaspersky.com/help/KSC/15.4/KSCAPI/a00406.html). Для карточки [HostGroup.SS_Read](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00519_aad22bccb30793b8aa7cd4e2d3a3f513c.html) читает только [SS_PRODINFO / .core / .independent / KLHINF](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00017.html). Имя, производитель и версия ОС необязательны. |
| Наблюдавшиеся файлы | [ACHostExeFilesSrvViewName](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00148.html) связывает `HOST_NAME` с файлом, версиями и последним запуском. Покрытие зависит от данных контроля программ. Статус службы недоступен. Полный путь и сертификаты исключены. |
| Оборудование хоста | `SrvView` → `HWInvPCSrvViewName`, привязка по `KLHST_WKS_HOSTNAME`. CPU имеет отдельные поля для частоты, числа ядер и потоков. Значения `dev_xpar2` и `dev_xpar3` зависят от типа устройства. [Поля конфигурации](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00310.html) |
| Политики | `Policy.GetEffectivePoliciesForGroup` возвращает активные и roaming-политики, влияющие на группу. `KLPOL_INHERITED` показывает наследование. `KLPOL_PROFILE_HST` добавляет наблюдаемые активные профили хоста. [Эффективные политики](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00559_a212d970469eda6f4449e224e845f52e8.html), [активные профили](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00172.html) |
| Задачи | `HostTasksSrvView` привязывает локальную задачу к хосту и отдаёт её состояние. `GroupTasksSrvView` включает задачи вышестоящих групп и суммарный прогресс. Для определения статуса отдельного узла внутри групповой задачи предусмотрен итератор статусов `Tasks.ResetHostIteratorForTaskStatusEx`. [Локальные задачи](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00323.html), [групповые задачи](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00327.html), [статус на узлах](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00588_a6bcfb502e372e359915334fd90ad3bdb.html) |
| Уязвимости хоста | `v_vapm_vulnerability` связывает находку с внутренним ID хоста. Для текущих находок фильтр проверяет отсутствие `tmDisappear`. Доступны CVE при наличии, оценка Kaspersky, дата обнаружения и признак назначенного исправления. [Поля VAPM](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00360.html) |
| Уязвимости группы | `HostGroup.FindHosts` выбирает [прямую группу и потомков](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00013.html). В [v_vapm_vulnerability](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00360.html) экземпляр определяется по `nVulnInstId` или `strVulnInstId` в контексте хоста. Строки с неоднозначной связью ID пропускаются со счётчиком. Сохраняются `nPatchDbId`, `nAssignedTaskId`, `bIsTaskAssignedPartly` и `bFixAssigned`. [SeverityRating](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00349.html) отражает классификацию Kaspersky. |
| Установка исправлений | [v_vapm_vulnerability](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00360.html) связывает экземпляр с `nVulnHstPatchId` и предоставляет `nVulnHstPatchInstallState`, `tmVulnHstPatchTimestamp`, `tmPatchTime` и `nFixPlanState`. [Коды установки](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00287.html). |
| Групповые задачи на хостах | [Tasks.ResetHostIteratorForTaskStatusEx](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00588_a6bcfb502e372e359915334fd90ad3bdb.html), [поля статуса](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00175.html) и [маски состояний](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00174.html). Историю предоставляет [Tasks.GetTaskHistory](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00588_ad2c2951b5bcc62208b0a551ae24b0f0b.html), курсор читается и освобождается через EventProcessing. |
| Аудит ролей | [HstAccessControl.FindRoles](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00524_a8c3de2270cbb464e9276ddbdc6783a8b.html) возвращает каталог, [GetRole](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00524_a62d0672e7b162e39e0910c1fad1284b3.html) — [определения ролей](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00133.html). [AdmGroupsAclRolesSrvViewName](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00201.html) используется для агрегированных количеств строк назначений одной группы. Сводка описывает видимую конфигурацию ролей. |
| Аудит ревизий объекта | [ExtAudObjects](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00317.html) требует `ObjId` как типизированный `paramLong` и `ObjType` в `pParams`. Для политики, задачи и группы применяются [коды 1, 2 и 8](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00316.html). `ObjTime` задаёт период, `ObjRevision` и `OpCode` описывают сохранённую операцию. Из `UserId` вычисляется только наличие наблюдаемого исполнителя. |
| События | `EventsSrvViewName` возвращает события с 64-битным ID, временем публикации и регистрации, типом, важностью, хостом и продуктом. Фильтры периода строятся по `rise_time`, хост определяется по `hostname`, прямая группа — по `group_id`. Сортировка по `rise_time`, `event_db_id`, `KLVSRV_ID` выполняется на стороне KSC. Курсор `SrvView` освобождается после каждой выборки. [Поля событий](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00208.html), [синтаксис фильтра](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00001.html), [SrvView.ResetIterator](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00585_ae1e73fa1199127de4cd8dd9a0059b729.html) |
| Инциденты | `HostGroup.FindIncidents` фильтрует `KLINCDT_ADDED`, `KLINCDT_SEVERITY`, `KLINCDT_IS_HANDLED`, `KLHST_WKS_HOSTNAME` и `KLINCDT_ID`. Результат читается через `ChunkAccessor` с освобождением дескриптора. Важность инцидента кодируется значениями 1–3. Карточка дополнительно получает контекст хоста и его управляемых продуктов. [FindIncidents](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00519_a5b76f3c6aa7737a9bb502a12c6186820.html), [атрибуты инцидента](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00092.html), [важность инцидента](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00034.html) |
| Детекты и обработка | `RptViractSrvViewName` связывает ID обнаружения `nEventVirus` и ID события обработки `nEventResult`. Запрос передаёт четыре обязательных словаря локализаций для типов, методов, средств обнаружения и результатов. `tmVirusFoundTime` задаёт период, `sHostId` и `nGroupId` задают область. `nEViractResult` и `sResultEvent` сохраняются как отдельные исходные данные. [Атрибуты представления](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00155.html), [результаты обработки](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00156.html), [параметры событий обнаружения и обработки](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00487.html) |
| Стороннее ПО | `InventoryApi.GetHostInvProducts` возвращает зарегистрированное на хосте ПО с полями `DisplayName` и `DisplayVersion`. [Инвентаризация хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00526_a0f464854ef7836666be83a7fede55279.html) |
| Версии ПО в группе | `HostGroup.FindHosts` выбирает хосты по прямой группе или по группе-предку и возвращает `grp_full_name`. Отчёт сопоставляет эту выборку с результатами `GetHostInvProducts` для каждого хоста. [Поля хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00011.html), [фильтр по группе-предку](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00013.html) |
| Управляемые продукты и компоненты | `GetHostProducts` даёт имя продукта и ключ версии, `GetComponentsForProductOnHost` — компоненты. Их версии состоят из четырёх 16-битных частей. [Продукты](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00519_a3462eed9c19e7c832333a09301a044aa.html), [компоненты](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00304.html) |

## Источники записей ПО

В описании `GetHostInvProducts` указан `KLEVP_EA_PARAM_1`, в
[структуре HostProducts клиента go-ksc](https://pkg.go.dev/github.com/pixfid/go-ksc/kaspersky#HostProducts)
используется `GNRL_EA_PARAM_1`. Поддерживаются оба ключа. Неизвестный непустой
контейнер считается ошибкой. Для хоста важна привязка к внутреннему ID.
[InvSrvViewName](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00144.html)
содержит общий каталог с количеством хостов. Одно присутствие версии в каталоге
не подтверждает её установку на конкретном устройстве.

## Интерпретация данных

- Для Мультифактора можно искать конкретный компонент, например `MULTIFACTOR Logon`.
  Для RT EDR поиск проверяет варианты написания RT EDR, RT Protect EDR, Solar EDR
  и [Linux-пакет avd](https://rt-ib.ru/docs/Руководство%20Пользователя%20RT%20Protect%20EDR.pdf#page=28). Сопоставьте
  название и издателя с записью в вашем реестре ПО. Источник версии — последняя
  инвентаризация конкретного хоста. [MULTIFACTOR Logon](https://multifactor.ru/docs/windows-logon-2fa/), [Solar EDR](https://rt-solar.ru/services/edr/documentation/)
- Пустые результаты по ПО, оборудованию и уязвимостям требуют сверки с датой
  последней связи Агента администрирования, настройками сбора и доступом к данным.
  Поиск хостов и групп ограничен текущим экземпляром KSC или указанным
  виртуальным сервером. [Атрибуты хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00011.html), [область поиска](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00003.html)
- Список политик группы показывает конфигурацию KSC. Для проверки конкретного
  хоста сверяйте активный профиль с продуктом, временем последней связи и
  данными консоли KSC. [Атрибуты политик](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00112.html)
- История событий отражает сохранённые в KSC сведения, доступные сервисной
  учётной записи в рамках запроса. Для прямой группы используется `group_id`
  из представления событий, без автоматического включения вложенных групп.
  Курсор отдельного вызова MCP не фиксирует выборку между разными запросами.
- Инцидент и историческое событие имеют разные идентификаторы. Документированное
  уведомление `KLSRV_EV_INCIDENT_ADDED` содержит `KLINCDT_ID` и доступно через
  `ConEvents`. В `EventsSrvViewName` нет этого поля. Хронологический запрос
  карточки связывает события по известному `KLHST_WKS_HOSTNAME` и периоду.
  Источник продукта не стандартизирован в общих атрибутах инцидента.
  [Уведомление об инциденте](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00396.html),
  [историческое представление событий](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00208.html).

На стенде стоит сверить ответы для одного известного хоста и его группы с
консолью KSC, включая историческую и текущую находку и точные названия агентов.
Следующие сценарии для разработки — хостовые статусы групповых задач и отчёт
по аппаратному составу парка.
