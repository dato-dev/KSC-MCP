# KSC Open API 15 для аналитиков информационной безопасности

Исследование справочника Kaspersky Security Center 15 для планирования следующих возможностей MCP (18 декабря 2026 г.).

## Охват

Из [каталога классов KSC Open API 15](https://support.kaspersky.com/help/KSC/15/KSCAPI/annotated.html) учтены все 113 классов. Из [перечня SrvView](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00154.html) учтены все 66 уникальных именованных представлений (68 строк, два имени встречаются повторно). В приоритетных сценариях дополнительно изучены сигнатуры методов, поля, связи между объектами и способы неполной выдачи данных. Для остальных классов карта показывает место в архитектуре и возможную область применения. Полный указатель методов и обзор подсистем доступны в [Class Members](https://support.kaspersky.com/help/KSC/15/KSCAPI/functions.html) и [Open API Subsystems](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00399.html).

## Существующие возможности проекта

37 MCP-инструментов охватывают поиск устройств и групп, индивидуальную карточку хоста, оборудование, инвентаризацию ПО, поиск исполняемых файлов, версии компонентов, эффективные политики на уровне группы и активные профили, локальные и групповые задачи, находки по уязвимостям хоста и группы, сводку версий MULTIFACTOR и RT EDR, состояние endpoint-защиты в группе, хронологию зарегистрированных событий, очередь и карточку инцидентов, детекты с результатами обработки и Excel-выгрузки. Тикеты [#1](https://github.com/dato-dev/KSC-MCP/issues/1), [#2](https://github.com/dato-dev/KSC-MCP/issues/2), [#3](https://github.com/dato-dev/KSC-MCP/issues/3) и [#4](https://github.com/dato-dev/KSC-MCP/issues/4) реализованы и закрыты. По тикету [#5](https://github.com/dato-dev/KSC-MCP/issues/5) реализованы `search_events` и `export_events`. По тикету [#6](https://github.com/dato-dev/KSC-MCP/issues/6) реализованы `list_incidents`, `get_incident_card` и `export_incidents`. По тикету [#7](https://github.com/dato-dev/KSC-MCP/issues/7) реализованы `report_detections` и `export_detections`. По тикету [#8](https://github.com/dato-dev/KSC-MCP/issues/8) реализованы `report_group_vulnerabilities` и `export_group_vulnerabilities`. По [#9](https://github.com/dato-dev/KSC-MCP/issues/9) доступны `report_group_patch_status` и `export_group_patch_status`. По [#10](https://github.com/dato-dev/KSC-MCP/issues/10) доступны `report_group_task_status`, `export_group_task_status` и `get_task_host_history`. По [#11](https://github.com/dato-dev/KSC-MCP/issues/11) доступны `report_access_roles` и `export_access_roles` для агрегированного аудита ролей. По [#12](https://github.com/dato-dev/KSC-MCP/issues/12) доступны `report_object_revisions` и `export_object_revisions` для метаданных сохранённых ревизий.

Дальнейшие возможности следует строить вокруг вопросов аналитика, используя существующие механизмы чтения, сессий, фильтрации, курсоров и Excel-выгрузки. Для прикладных кейсов предлагается сохранить режим чтения KSC.

## Приоритетные сценарии

Приоритет P0 обозначает предложенный ближайший этап разработки, P1 — следующий набор сценариев, P2 — специализированные направления, требующие уточнения продукта или доступных данных.

| Приоритет и кейс | Что получает аналитик | Источник KSC 15 |
| --- | --- | --- |
| P0. Состояние endpoint-защиты в группе | Сводка устройств с предупреждениями, критическим состоянием, устаревшими базами, потерей связи с Агентом, состоянием real-time protection и EDR. Причина статуса, дата обновления и последние известные данные отдельно. | `HostGroup.FindHosts`, `GetHostInfo`, `GetComponentsForProductOnHost`; параметры и маски [хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00011.html), [причины статуса](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00008.html), [состояния компонентов](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00010.html) |
| P0. Поиск событий и хронология расследования | События за выбранный период по устройству или области, фильтры по типу и важности, дата публикации и регистрации, источник, идентификатор события, пагинация. | `EventsSrvViewName`, `EventProcessingFactory.CreateEventProcessing2` / `CreateEventProcessingForHost2`; [события](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00208.html), [атрибуты](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00128.html), [фильтры](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00129.html) |
| P0. Очередь инцидентов KSC | Инциденты по периоду, важности и статусу обработки; карточка по ID, затронутый хост, продукт и связь с соответствующей хронологией. Статусы сохраняются по правилам KSC. | [`HostGroup.FindIncidents`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00519_a5b76f3c6aa7737a9bb502a12c6186820.html), [поля инцидента](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00092.html) |
| P0. Детекты и результат обработки | Какие детекты зарегистрировал KSC, чем закончилась обработка объекта; необработанные/неподтверждённые результаты, динамика за период, сводка по группам. | [`RptViractSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00155.html), документированные [события обнаружения](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00487.html) |
| P0. Уязвимости группы и сводка по CVE | Количество отдельных находок и затронутых хостов, оценки Kaspersky, наблюдаемые версии, дата обнаружения и наличие назначенного исправления. Область включает вложенные группы. | [`v_vapm_vulnerability`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00360.html), [фильтр группы-предка](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00013.html) |
| P0. Подтверждение исправлений | Назначено, устанавливается, установлено, сбой, ожидается перезагрузка, исчезновение находки; доказательства на конкретном хосте и дата актуальности. | [`v_vapm_update`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00361.html), [план исправления](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00353.html), [состояния установки](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00287.html) |
| P0/P1. Персональный статус групповой задачи | На каких хостах проверка или обновление завершились успешно, находятся в процессе, завершились ошибкой или требуют повторной проверки; начало, окончание, прогресс и описание состояния. | [`Tasks.ResetHostIteratorForTaskStatusEx`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00588_a6bcfb502e372e359915334fd90ad3bdb.html), [атрибуты статусов](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00175.html), [`Tasks`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00588.html) |
| P1. Поиск известного индикатора в имеющейся телеметрии | Поиск предоставленного аналитиком хеша в сохранённых детектах и зарегистрированных App Control файлах в разрешённой области KSC. Источники свидетельств и время наблюдения показываются отдельно. | [`RptViractSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00155.html), [`ACExeFilesSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00147.html), [`ACHostExeFilesSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00148.html) |
| P1. Аудит охвата активов | Сопоставление известных KSC устройств, видимых KSC объектов AD и управляемых групп; неуправляемые и давно не наблюдавшиеся устройства, неизвестные результаты сопоставления. | [`AdHostsListSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00106.html), [`HostGroup`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00519.html), [поля хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00011.html) |
| P1. Сравнение политики с базовой | Выбранные контрольные параметры политики и активных профилей для поддерживаемого продукта, расхождения с согласованным baseline, состояние последней синхронизации. | [`Policy.GetPolicyContents`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00559_a2a895a651f644193ac33a455947d392f.html), [`PolicyProfiles.GetEffectivePolicyContents`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00560_ab51893e85f32e8334cec85011ced6f29.html), [профили хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00172.html) |
| P1. Аудит административных изменений | Кто и когда изменил конкретную политику, задачу, группу, пользователя или сервер; версии объекта и отбор допустимых для показа изменений. | [`ExtAudObjects`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00317.html), [`ExtAud`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00509.html), [типы объектов](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00316.html) |
| P1. Роли и доступ к KSC | Назначенные роли в группе, права по функциональным областям, связи учётных записей с группами. Уточнение наследования и оценка по согласованному перечню разрешений. | [`AdmGroupsAclRolesSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00201.html), [функциональные области](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00132.html), [каталог представлений](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00154.html) |
| P1. Метаданные карантина и необработанных объектов | Объекты, хосты, даты и зарегистрированные состояния, доступные ошибки. Возможность сверки с событием детекта по документированным идентификаторам. | [`Quarantine`, `Backup`, `TIF`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00152.html) |
| P1. Контроль устройств и шифрования | Наблюдаемые устройства, отчёт по шифрованию и зарегистрированным ошибкам защиты данных в группе. | [`DCDevicesList`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00166.html), [`DCHostDevicesList`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00168.html), [`FDEHostDevices`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00369.html), [`HostDpeErrorsList`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00374.html) |
| P2. Аномалии и телеметрия приложений | Срабатывания Adaptive Anomalies Control и контекст за период для поддержки анализа; состояние источника данных. | [`AdSecDetectResSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00366.html), [`AdSecManager`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00491.html) |
| P2. Надёжность инфраструктуры ИБ | Метаданные сертификатов, результат контроля целостности серверных модулей, доступные параметры доставки событий в SIEM; мониторинг по измеряемым показателям. | [`CertStatusSrvViewName`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00384.html), [`ModulesIntegrityCheck.GetIntegrityCheckInfo`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00543.html), [`SiemExport.GetSiemSettings`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00576.html) |
| P2. Наблюдаемость MDM, облаков и PLC | Расхождения охвата и учёт устройств из специализированных подсистем при наличии этих источников у организации. | `UserDevicesApi`, `SrvCloud`, `PLCDevApi`; [каталог представлений](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00154.html) |

## Семантика и источники данных

- Идентичность устройства — внутренний ID `KLHST_WKS_HOSTNAME` в контексте Сервера администрирования и виртуального сервера. Отображаемое имя/FQDN пригодно для разрешения запроса, операции над найденными данными используют ID. Для поиска всего поддерева уже применяем прямую группу и группу-предка. [Атрибуты хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00011.html), [поисковые поля](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00013.html)
- Для событий хранить UTC публикации (`rise_time`) и регистрации (`registration_time`), ID, тип, источник/продукт и область запроса. Для связи инцидента с событиями нужны наблюдаемые идентификаторы; связь по хосту и времени — основание для поиска контекста. [Атрибуты событий](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00128.html), [поля инцидента](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00092.html)
- По детектам коррелировать доступный идентификатор обнаруженного объекта и события обработки в рамках хоста и продукта. Для App Control ID файла связывать с зарегистрированными экземплярами на хостах. Журналы отражают данные собранных подсистем за доступный период. [События обнаружения](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00487.html), [экземпляры исполняемых файлов](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00148.html)
- В отчёте по уязвимостям учитывать идентификатор экземпляра находки и отдельные строки исправлений; сводки должны отдельно считать экземпляры, хосты и CVE. Назначение, установка, перезагрузка и исчезновение находки моделируются отдельными состояниями. [Виды уязвимостей](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00360.html), [состояния установки](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00287.html)
- Сведения о политике KSC, активных профилях, вычисленной эффективной конфигурации и фактическом состоянии компонента — разные источники доказательств. Для вывода о состоянии проверять последнее наблюдение, область применения и формат настроек конкретного продукта. [Эффективные настройки политики](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00560_ab51893e85f32e8334cec85011ced6f29.html), [поля хоста](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00011.html)
- Аудит `ExtAudObjects` запрашивается для конкретного типа и ID объекта, после чего доступны ревизии. Для общей ленты событий администрирования следует отдельно проверить полноту соответствующих событий KSC. Доступ к ролям, политикам, инвентаризации, VAPM и журналам определяется конфигурацией конкретного экземпляра, правами учётной записи, включёнными подсистемами и лицензированием. [ExtAud](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00509.html), [состав аудита](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00317.html), [функциональные области](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00132.html)

## Общие требования к выдаче MCP

- Для каждого сценария фиксировать область (сервер/виртуальный сервер, группа и рекурсия), интервал, дату последнего наблюдения и источник. Показывать отсутствие данных, ошибки чтения и доступное покрытие отдельно от отрицательных результатов поиска.
- Ограничивать размер страницы/интервал и освобождать серверные курсоры. Использовать целевые типизированные запросы с параметрами, соответствующими задачам аналитика.
- Для объёмных отчётов и оперативного обмена использовать уже реализуемый в проекте подход: сводка и файл формируются из одного прохода. При необходимости длительного хранения истории, сравнения независимых снимков или фонового сбора обсудить отдельную задачу и хранилище.
- Содержание событий, названия объектов и конфигурацию KSC считать входными данными. Поля пользователей, секреты и бинарные данные раскрывать лишь в рамках целевого аналитического сценария и разрешений пользователя. В логах сохранять служебные поля и идентификаторы запросов, как в существующей архитектуре.
- Проверка применимости сценария включает эмуляцию документированных KSC-ответов через публичный MCP-вызов и сверку с консолью на доступном тестовом экземпляре. На реальном сервере текущие возможности API ещё предстоит проверить.

## Полная карта классов

Каждый класс отнесён ровно к одному домену по его назначению. Классы включают операции управления, а выбранные прикладные сценарии используют документированные операции чтения и служебные операции сессий и курсоров.

| Домен | Классы | Аналитическое применение |
| --- | --- | --- |
| Устройства, группы, иерархия и охват | `HostGroup`, `AdHosts`, `GroupSync`, `GroupSyncIterator`, `HostMoveRules`, `HostTagsApi`, `HostTagsRulesApi`, `ListTags`, `ScanDiapasons`, `SubnetMasks`, `VServers`, `VServers2`, `ServerHierarchy`, `CloudAccess`, `SrvCloud`, `SrvCloudStat`, `Multitenancy`, `ExtTenant` | Об инвентаризации, группах, тегах и охвате |
| События, инциденты и аудит | `ConEvents`, `EventNotificationProperties`, `EventNotificationsApi`, `EventProcessing`, `EventProcessingFactory`, `ExtAud`, `SiemExport`, `SpamEvents`, `SmsQueue`, `SmsSenders` | Расследования, лента событий, журнал изменений и сведения о доставке уведомлений |
| Телеметрия защиты и контроль приложений | `AdSecManager`, `AppCtrlApi`, `FileCategorizer2`, `KillChain`, `QBTNetworkListApi`, `NagNetworkListApi`, `KsnInternal` | Данные детектов, зарегистрированные исполняемые файлы, метаданные карантина и наблюдения компонентов |
| Инвентаризация, устройства и защита данных | `HWInvStorage`, `InventoryApi`, `OsVersion`, `PLCDevApi`, `UserDevicesApi`, `DataProtectionApi`, `DpeKeyService`, `MdmCertCtrlApi` | Инвентарь устройств/ПО, сведения о шифровании и управлении устройствами |
| Уязвимости, исправления и обновления | `IVapmSrvService`, `VapmControlApi`, `PatchParameters`, `Updates` | Учёт находок, метаданные исправлений и состояние установки |
| Задачи, доставка и обновляемые компоненты | `Tasks`, `HostTasks`, `GroupTaskControlApi`, `AsyncActionStateChecker`, `AKPatches`, `KLEVerControl`, `PackagesApi`, `RetrFiles`, `SrvRi`, `UaControl`, `UpdComps`, `TrafficManager`, `NlaDefinedNetworks`, `WolSender` | Результаты задач, обновления, распространение и распределённые компоненты |
| Политики и настройки | `Policy`, `PolicyProfiles`, `SsContents`, `AdmServerSettings`, `SrvSsRevision`, `ServerTransportSettings`, `IWebSrvSettings`, `GuiContext` | Эффективные политики, профили, настройки и версии конфигурации |
| Доступ, учётные записи, аутентификация и сертификаты | `AdfsSso`, `HstAccessControl`, `SecurityPolicy`, `SecurityPolicy3`, `IWebUsersSrv`, `OAuth2`, `ProductUserTokenIssuer`, `Session`, `TotpGlobalSettings`, `TotpUserSettings`, `TotpRegistration`, `CertPoolCtrl`, `CertPoolCtrl2`, `CertUtils` | Матрица ролей, разрешений и метаданные аутентификации/сертификатов |
| Лицензии и ёмкость | `InvLicenseProducts`, `KeyService`, `KeyService2`, `LicenseInfoSync`, `LicenseKeys`, `LicensePolicy`, `Limits` | Доступность функций и сроки/ёмкость лицензий |
| Диагностика, шлюзы и серверная эксплуатация | `CgwHelper`, `GatewayConnection`, `NagCgwHelper`, `NagGuiCalls`, `NagHstCtl`, `NagRdu`, `NagRemoteScreen`, `ModulesIntegrityCheck`, `DatabaseInfo` | Состояние сервера и диагностика Агента, инфраструктурное обслуживание |
| Служебные интеграции и консоль | `FilesAcceptor`, `Gcm`, `MigrationData`, `PluginData`, `PluginDataStorage`, `ProductBackendIntegration`, `PushServerOApi`, `ServiceNwcCommandProvider`, `ServiceNwcDeployment`, `SrvIpmNewsAndStatistics` | Подключение компонентов и поддержка консоли/интеграций |
| Отчёты и выборки | `SrvView`, `ChunkAccessor`, `QueriesStorage`, `ReportManager` | Поиск, постраничное чтение, агрегации и отчётные данные |

Источник для всех 113 имён: [Class List](https://support.kaspersky.com/help/KSC/15/KSCAPI/annotated.html).

## Полная карта представлений SrvView

Каталог содержит 68 строк и 66 уникальных имён. `AclAnalysisResults` и `AclAnalysisExeFilesResults` в нём встречаются дважды. Каталог сгруппирован по характеру данных.

| Домен данных | Имена представлений |
| --- | --- |
| Инвентарь приложений и лицензии | `InvSrvViewName`, `InvDisplayNameGroupingSrvView`, `InvLicenseKeysSrvViewName` |
| Исполняемые файлы и контроль приложений | `ACExeFilesSrvViewName`, `ACHostExeFilesSrvViewName`, `ACExeFilesSoftInvSrvViewName`, `ACHostExeFilesSoftInvSrvViewName`, `ACExeFileCertificatesSrvViewName`, `klcategories`, `customcategories`, `FcGSynHstInfoSrvView`, `AdSecDetectResSrvViewName` |
| События, детекты и списки вредоносных объектов | `Quarantine`, `Backup`, `TIF`, `EventsSrvViewName`, `RptViractSrvViewName` |
| Политики, синхронизация, теги и сетевые профили | `KLPOL_PROFILE_HST`, `PolProfileAclRolesSrvViewName`, `HostTagsRulesSrvView`, `GroupSyncHstSrvView`, `KLPOLNLA_LOCATION_NAMES_SRVVIEW` |
| Права и аудит изменений | `GlobalUsersListSrvViewName`, `AclAnalysisResults`, `AclAnalysisExeFilesResults`, `SplUserGroupSrvViewName`, `AdUsersListSrvViewName`, `AdmGroupsAclRolesSrvViewName`, `GlobalUserGroupSrvView`, `ExtAudObjects`, `ExtAudInTrashObjects` |
| Устройства, сеть и аппаратная инвентаризация | `PLCDevicesSrvViewName`, `DCDevicesList`, `DCHostDevicesList`, `AdHostsListSrvViewName`, `VirtualMachinesSrvViewName`, `CloudContainersSrvViewName`, `CloudHostsSrvViewName`, `SubnetMasksSrvViewName`, `HWInvPCSrvViewName`, `HWInvDeviceSrvViewName`, `HWInvManufSrvViewName`, `HWInvDrvProvSrvViewName`, `HWInvStorageSrvViewName`, `HWInvStorageHistorySrvViewName`, `SilverImageHst`, `AkDomainsSrvView`, `SrvHrchViewName`, `UmdmDevices`, `UmdmAllDevices` |
| Задачи и обновления | `HostTasksSrvView`, `GroupTasksSrvView`, `SrvHierarchyStatSrvViewName`, `v_wus_upd_category`, `v_wus_upd_revision`, `v_vapm_vulnerability`, `v_vapm_update`, `v_klever_distrib` |
| Шифрование и сертификаты | `FDEHostDevices`, `FDEHostUsers`, `HostDpeErrorsList`, `CertStatusSrvViewName` |
| Служебные интеграции и статус лицензий/договоров | `SmsQueueSrvViewName`, `SmsSendersSrvViewName`, `EulaSrvViewName`, `IpmSrvViewName` |

Источник для представлений: [List of supported srvviews](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00154.html). Общий механизм чтения: [`SrvView`](https://support.kaspersky.com/help/KSC/15/KSCAPI/a00585.html).

## Согласованный план разработки

- Первая волна включает семь сценариев P0, включая статусы групповых задач на конкретных хостах.
- Область первой волны — один Сервер администрирования KSC и выбранный виртуальный сервер с группами.
- Запросы выполняются по требованию. Для сводных отчётов доступна опциональная Excel-выгрузка из того же результата.
- Сценарии P1 и P2 уточняются с учётом реально доступных источников на стенде.
- Историческая аналитика (регулярные снимки и сравнение наблюдений по периодам) — завершающий этап после реализации оперативных сценариев. Требования к периодичности, срокам хранения и хранилищу согласуем на этом этапе.

### Первая волна в GitHub Issues

| Тикет | Сценарий | Блокируется |
| --- | --- | --- |
| [#4](https://github.com/dato-dev/KSC-MCP/issues/4) | Состояние endpoint-защиты в группе | — |
| [#5](https://github.com/dato-dev/KSC-MCP/issues/5) | Поиск событий и хронология расследования | — |
| [#6](https://github.com/dato-dev/KSC-MCP/issues/6) | Список и карточка инцидентов | #5 |
| [#7](https://github.com/dato-dev/KSC-MCP/issues/7) | Детекты и результаты обработки угроз | — |
| [#8](https://github.com/dato-dev/KSC-MCP/issues/8) | Сводка уязвимостей по группам и CVE | — |
| [#9](https://github.com/dato-dev/KSC-MCP/issues/9) | Контроль установки исправлений | #8 |
| [#10](https://github.com/dato-dev/KSC-MCP/issues/10) | Статусы групповых задач на хостах | — |

Задача #4 закрыта. Задачи #5–#10 остаются открытыми. Две зависимости созданы в GitHub в виде нативных связей blocked by.
