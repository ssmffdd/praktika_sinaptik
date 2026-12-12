# Этап 0.8.1 — выборочный анализ клиентских логов в Google Colab
# Скрипт загружает только внешний архив и читает небольшие фрагменты выбранных файлов

import csv  # Подключение инструментов для записи сводных таблиц
import hashlib  # Подключение хеширования для обезличивания путей
import io  # Подключение инструментов для чтения текстовых фрагментов
import json  # Подключение формата промежуточных результатов
import math  # Подключение вычислений для распределённой выборки
import re  # Подключение поиска диагностических признаков
import shutil  # Подключение проверки свободного места
import tempfile  # Подключение ограниченного временного хранения вложенных архивов
import zipfile  # Подключение чтения ZIP без полной распаковки
from collections import Counter, defaultdict  # Подключение инструментов для подсчётов
from pathlib import Path  # Подключение работы с путями
import pandas as pd  # Подключение формирования сводных таблиц
import requests  # Подключение загрузки архива с Яндекс Диска

PUBLIC_KEY = "https://disk.yandex.ru/d/UYuFNCrHvWR3DQ"  # Публичная ссылка на материалы третьего кейса
DOWNLOAD_API = "https://cloud-api.yandex.net/v1/disk/public/resources/download"  # Адрес API для прямой загрузки файла
ROOT = Path("/content") if Path("/content").exists() else Path.cwd()  # Выбор рабочей папки Colab
OUTER_PATH = ROOT / "case3_logs_outer.zip"  # Путь к внешнему архиву в облачной среде
CHECKPOINTS = ROOT / "case3_logs_cloud_checkpoints"  # Папка для промежуточных результатов
SUMMARY_PATH = ROOT / "case3_logs_cloud_sample.csv"  # Путь к итоговой сводке по выбранным ZIP
ISSUES_PATH = ROOT / "case3_logs_cloud_issue_types.csv"  # Путь к сводке по видам технических сигналов
USER_SAMPLE = 60  # Число различных пользовательских папок в основной выборке
MAX_FILES_IN_ZIP = 5  # Максимум читаемых файлов из одного вложенного ZIP
MAX_BYTES_PER_FILE = 131072  # Ограничение объёма чтения каждого файла в байтах
MAX_LINES_PER_FILE = 500  # Ограничение числа строк каждого выбранного файла
MD_ZIP_NAMES = {"DAMP6PU3D8.zip", "DAK4NTDSKC.zip", "DASGRV453C.zip", "DAOND6KJ5S.zip", "DAP5Q4DGN0.zip", "DAL1FH4QV8.zip", "DAMAEM1D2C.zip", "DAL6RTDTSK.zip", "DALTPUF9H4.zip", "DAQFIO4714.zip", "DALB9DQ7U0.zip", "DALMP14C8G.zip", "DALQF49Q60.zip", "DALQS30STK.zip"}  # Названия архивов с редкими диагностическими файлами по проверенной инвентаризации
CATEGORY_RULES = [("Оплата_подписка", re.compile(r"payment|purchase|billing|subscription|subscribe|premium|trial|tariff|paywall", re.I)), ("VPN", re.compile(r"\b(vpn|xray|vless|wireguard|tunnel|tun2socks|proxy)\b", re.I)), ("Сеть_API", re.compile(r"network|socket|https?\b|\bdio\b|\bdns\b|\bssl\b|\btls\b|connection|fetch|request|timeout|handshake|internet", re.I)), ("Авторизация", re.compile(r"auth|login|signup|register|token|profile|account|firebase", re.I)), ("Запуск", re.compile(r"bootstrap|startup|splash|initializ|app.start|app.exit|crash", re.I))]  # Подготовка правил тематической классификации
SEVERITY_PATTERN = re.compile(r"(?<!\S)\[(E|W|ERROR|WARN)\](?=\s|$)", re.I)  # Подготовка поиска явно обозначенного уровня журнала
FAILURE_PATTERN = re.compile(r"\b(exception|fatal|failed|failure|crashed|crash|timed?\s*out|connection\s+refused|permission\s+denied|formatexception)\b|ошибка|не удалось", re.I)  # Подготовка поиска диагностических признаков
EXCEPTION_PATTERN = re.compile(r"\b([A-Za-z][A-Za-z0-9_.]{0,80}(?:Exception|Error))\b")  # Подготовка поиска названий типов исключений
PLATFORM_PATTERN = re.compile(r"Running on Os\.([A-Za-z]+)", re.I)  # Подготовка поиска платформы приложения
VERSION_PATTERN = re.compile(r"App version\s+([A-Za-z0-9._-]+)", re.I)  # Подготовка поиска версии приложения


def short_hash(value):  # Функция создания краткого обезличенного ключа
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]  # Возврат устойчивого хеша без исходного идентификатора


def download_archive():  # Функция загрузки внешнего архива напрямую в Colab
    if OUTER_PATH.exists() and zipfile.is_zipfile(OUTER_PATH):  # Проверка готовой загруженной копии архива
        print("Внешний архив уже доступен в Colab, повторная загрузка не требуется")  # Вывод сообщения о повторном использовании файла
        return  # Завершение функции без повторной загрузки
    free = shutil.disk_usage(ROOT).free  # Получение доступного места на диске облачной среды
    if free < 7 * 1024**3:  # Проверка наличия достаточного пространства с запасом
        raise OSError("В Colab недостаточно свободного места для внешнего ZIP")  # Сообщение о нехватке места
    response = requests.get(DOWNLOAD_API, params={"public_key": PUBLIC_KEY, "path": "/logs.zip"}, timeout=90)  # Получение временной ссылки на архив
    response.raise_for_status()  # Проверка ответа API
    direct_url = response.json()["href"]  # Получение прямого адреса загрузки
    part_path = OUTER_PATH.with_suffix(".zip.part")  # Определение имени незавершённой загрузки
    if part_path.exists():  # Проверка остатка предыдущей неполной загрузки
        part_path.unlink()  # Удаление недокачанного файла перед безопасным повтором
    total = 0  # Подготовка счётчика принятых байтов
    next_notice = 512 * 1024**2  # Подготовка порога вывода прогресса
    print("Загрузка внешнего ZIP напрямую с Яндекс Диска в Colab")  # Вывод информации о начале загрузки
    with requests.get(direct_url, stream=True, timeout=(30, 180), headers={"Accept-Encoding": "identity"}) as remote:  # Открытие загрузки архива небольшими блоками
        remote.raise_for_status()  # Проверка доступности данных по ссылке
        with open(part_path, "wb") as destination:  # Создание файла временной загрузки в Colab
            for block in remote.iter_content(chunk_size=4 * 1024**2):  # Последовательное получение блоков по четыре мегабайта
                if not block:  # Проверка пустого блока данных
                    continue  # Пропуск блока без содержимого
                destination.write(block)  # Сохранение полученного блока на облачный диск
                total += len(block)  # Обновление объёма скачанных данных
                if total >= next_notice:  # Проверка достижения очередного порога прогресса
                    print(f"Загружено примерно {total / 1024**3:.2f} ГиБ")  # Вывод объёма загрузки
                    next_notice += 512 * 1024**2  # Обновление следующего порога прогресса
    if not zipfile.is_zipfile(part_path):  # Проверка формата полностью полученного файла
        raise ValueError("Полученный файл не распознаётся как ZIP, исследование не начинается")  # Сообщение об ошибке загрузки
    part_path.replace(OUTER_PATH)  # Сохранение полностью загруженного архива под постоянным именем
    print(f"Загрузка завершена, размер {total / 1024**3:.2f} ГиБ")  # Вывод общего размера внешнего архива


def discover_nested(outer):  # Функция поиска пользовательских ZIP во внешнем архиве
    nested = [entry for entry in outer.infolist() if not entry.is_dir() and entry.filename.lower().endswith(".zip")]  # Получение каталога вложенных архивов без распаковки
    grouped = defaultdict(list)  # Подготовка групп вложенных ZIP по пользовательской папке
    for entry in nested:  # Последовательный просмотр найденных ZIP
        parts = entry.filename.replace("\\", "/").split("/")  # Разделение относительного пути на компоненты
        user_folder = parts[-2] if len(parts) >= 2 else "unknown"  # Получение имени папки пользователя
        grouped[user_folder].append(entry)  # Добавление архива в соответствующую группу
    return nested, grouped  # Возврат перечня архивов и распределения по папкам


def select_archives(nested, grouped):  # Функция равномерного отбора разных пользователей и редкой диагностики
    users = sorted(grouped, key=lambda value: (not value.isdecimal(), int(value) if value.isdecimal() else value))  # Упорядочивание пользовательских папок без случайного смещения
    count = min(USER_SAMPLE, len(users))  # Определение доступного числа папок для основной выборки
    selected = {}  # Создание словаря выбранных архивов без повторов
    for index in range(count):  # Последовательный отбор пользовательских папок
        position = min(len(users) - 1, math.floor((index + 0.5) * len(users) / count))  # Выбор равномерно распределённой позиции пользователя
        candidates = sorted(grouped[users[position]], key=lambda entry: (entry.file_size, entry.filename))  # Сортировка архивов пользователя по размеру
        entry = candidates[len(candidates) // 2]  # Выбор архива среднего размера из папки пользователя
        selected[entry.filename] = entry  # Добавление архива без повторов
    for entry in nested:  # Просмотр полного каталога на наличие редкой диагностики
        if Path(entry.filename).name.upper() in {name.upper() for name in MD_ZIP_NAMES}:  # Проверка имени по ранее найденным диагностическим архивам
            selected[entry.filename] = entry  # Добавление архива с редкой диагностикой
    return sorted(selected.values(), key=lambda entry: entry.filename)  # Возврат стабильного списка для выборочного анализа


def select_members(inner):  # Функция отбора ограниченного числа логов из одного ZIP
    members = [entry for entry in inner.infolist() if not entry.is_dir()]  # Получение списка файлов во вложенном архиве
    logs = sorted((entry for entry in members if entry.filename.lower().endswith(".log")), key=lambda entry: entry.filename)  # Отбор файлов приложения
    diagnostics = sorted((entry for entry in members if entry.filename.lower().endswith(".txt") and "vpn_access" not in Path(entry.filename).name.lower()), key=lambda entry: ("error" not in entry.filename.lower(), entry.filename))  # Отбор текстового файла диагностики
    markdown = sorted((entry for entry in members if entry.filename.lower().endswith(".md")), key=lambda entry: entry.filename)  # Отбор редких диагностических Markdown
    chosen = []  # Создание списка файлов для чтения
    for position in sorted({0, len(logs) // 2, len(logs) - 1}) if logs else []:  # Выбор первого, среднего и последнего журнала приложения
        chosen.append(logs[position])  # Добавление очередного журнала к выборке
    if diagnostics:  # Проверка наличия текстового диагностического файла
        chosen.append(diagnostics[0])  # Добавление одного текстового файла
    if markdown:  # Проверка наличия редкой диагностики Markdown
        chosen.append(markdown[0])  # Добавление одного диагностического файла
    return members, chosen[:MAX_FILES_IN_ZIP]  # Возврат полного числа файлов и небольшого набора для чтения


def classify_line(line, filename):  # Функция классификации одной строки ограниченной выборки
    severity = SEVERITY_PATTERN.search(line)  # Поиск явной метки уровня приложения
    error = bool(severity and severity.group(1).upper() in {"E", "ERROR"})  # Определение наличия уровня ошибки
    warning = bool(severity and severity.group(1).upper() in {"W", "WARN"})  # Определение наличия уровня предупреждения
    if not severity and filename.lower().endswith(".txt"):  # Проверка меток Android в текстовых журналах
        logcat = re.search(r"^\d\d-\d\d\s+\d\d:\d\d:\d\d(?:\.\d+)?\s+\d+\s+\d+\s+([EW])(?:\s|$)", line)  # Поиск уровня Android Logcat
        error = bool(logcat and logcat.group(1) == "E")  # Выделение ошибки системного журнала
        warning = bool(logcat and logcat.group(1) == "W")  # Выделение предупреждения системного журнала
    textual = bool(FAILURE_PATTERN.search(line))  # Проверка текстового признака сбоя
    signal = error or warning or textual  # Определение наличия хотя бы одного диагностического признака
    category = "Прочее"  # Установка исходной категории диагностики
    if filename.lower().endswith(".md"):  # Проверка наличия формата Markdown
        category = "Диагностика_Windows"  # Выделение отдельной категории редкой диагностики
    else:  # Обработка остальных форматов журнала
        for label, pattern in CATEGORY_RULES:  # Последовательная проверка тематических правил
            if pattern.search(line):  # Проверка совпадения с правилом
                category = label  # Сохранение первой подходящей категории
                break  # Остановка повторной классификации строки
    exceptions = {match.group(1).split(".")[-1] for match in EXCEPTION_PATTERN.finditer(line)} if signal else set()  # Получение названий исключений без текста сообщений
    return error, warning, textual, signal, category, exceptions  # Возврат диагностических признаков строки


def analyze_archive(outer, entry):  # Функция ограниченного анализа одного вложенного ZIP
    row = {"Архив_код": short_hash(entry.filename), "Пользователь_код": short_hash(entry.filename.replace("\\", "/").split("/")[-2]), "Файлов_в_ZIP": 0, "Файлов_выбрано": 0, "Строк_прочитано": 0, "Строк_E": 0, "Строк_W": 0, "Строк_текстовый_сбой": 0, "Строк_сигнал": 0, "VPN": 0, "Оплата_подписка": 0, "Сеть_API": 0, "Авторизация": 0, "Запуск": 0, "Диагностика_Windows": 0, "Прочее": 0, "Платформы": "", "Версии": "", "Статус": "Успешно"}  # Создание обезличенных счётчиков архива
    issues = Counter()  # Создание счётчика типов исключений архива
    platforms = set()  # Подготовка множества обнаруженных платформ
    versions = set()  # Подготовка множества обнаруженных версий приложения
    try:  # Начало безопасной обработки выбранного вложенного архива
        with tempfile.SpooledTemporaryFile(max_size=8 * 1024**2) as buffer:  # Подготовка временного файла с ограниченным использованием памяти
            with outer.open(entry) as source:  # Открытие вложенного ZIP внутри внешнего архива
                shutil.copyfileobj(source, buffer, length=1024 * 1024)  # Копирование только одного вложенного ZIP в временный файл
            buffer.seek(0)  # Возврат к началу полученного вложенного архива
            with zipfile.ZipFile(buffer) as inner:  # Открытие каталога вложенного ZIP
                members, selected = select_members(inner)  # Выбор нескольких диагностических файлов
                row["Файлов_в_ZIP"] = len(members)  # Сохранение числа файлов по каталогу
                row["Файлов_выбрано"] = len(selected)  # Сохранение числа отобранных файлов
                for item in selected:  # Последовательное чтение коротких фрагментов выбранных файлов
                    with inner.open(item) as source:  # Открытие потока только текущего файла
                        text = source.read(MAX_BYTES_PER_FILE).decode("utf-8-sig", errors="replace")  # Чтение ограниченного фрагмента без полной распаковки
                    for line in text.splitlines()[:MAX_LINES_PER_FILE]:  # Просмотр только ограниченного числа строк файла
                        row["Строк_прочитано"] += 1  # Учёт очередной прочитанной строки
                        platforms.update(match.lower() for match in PLATFORM_PATTERN.findall(line))  # Сохранение обнаруженных платформ
                        versions.update(VERSION_PATTERN.findall(line))  # Сохранение обнаруженных версий
                        error, warning, textual, signal, category, exception_types = classify_line(line, item.filename)  # Выделение признаков текущей строки
                        row["Строк_E"] += int(error)  # Подсчёт строк уровня ошибки
                        row["Строк_W"] += int(warning)  # Подсчёт строк уровня предупреждения
                        row["Строк_текстовый_сбой"] += int(textual)  # Подсчёт текстовых признаков сбоя
                        if signal:  # Проверка наличия хотя бы одного диагностического признака
                            row["Строк_сигнал"] += 1  # Учёт сигнальной строки только один раз
                            row[category] += 1  # Учёт сигнальной строки по одной теме
                            issues.update(exception_types)  # Учёт названий исключений без исходных текстов
        row["Платформы"] = " | ".join(sorted(platforms))  # Сохранение набора платформ
        row["Версии"] = " | ".join(sorted(versions))  # Сохранение набора версий приложения
    except Exception as error:  # Обработка проблемы чтения одного вложенного архива
        row["Статус"] = f"Ошибка: {type(error).__name__}"  # Сохранение класса ошибки без идентификаторов
    return row, dict(issues)  # Возврат показателей архива и типов исключений


def save_results():  # Функция сохранения агрегированной сводки по всем завершённым архивам
    saved = []  # Подготовка списка обработанных архивов
    issue_rows = []  # Подготовка списка наблюдаемых типов ошибок
    for path in sorted(CHECKPOINTS.glob("*.json")):  # Последовательное чтение сохранённых контрольных результатов
        try:  # Начало безопасного чтения файла результата
            content = json.loads(path.read_text(encoding="utf-8"))  # Восстановление агрегированных показателей
            saved.append(content["summary"])  # Добавление результата архива в общую сводку
            for issue_type, count in content.get("issues", {}).items():  # Просмотр типов исключений отдельного архива
                issue_rows.append((content["summary"]["Архив_код"], issue_type, count))  # Сохранение агрегированного счётчика для анализа
        except (ValueError, KeyError, OSError):  # Обработка незавершённого контрольного файла
            continue  # Пропуск повреждённого промежуточного результата
    if saved:  # Проверка наличия завершённых архивов
        pd.DataFrame(saved).sort_values("Архив_код").to_csv(SUMMARY_PATH, index=False, encoding="utf-8-sig")  # Сохранение сводки по выбранным ZIP
    grouped = defaultdict(lambda: {"count": 0, "archives": set()})  # Создание агрегатов типов исключений
    for archive_code, issue_type, count in issue_rows:  # Последовательный просмотр типов исключений из всех архивов
        grouped[issue_type]["count"] += count  # Подсчёт появлений типа исключения в выборке
        grouped[issue_type]["archives"].add(archive_code)  # Учёт независимых архивов с этим типом
    records = [{"Тип_исключения": name, "Сообщений_в_выборке": value["count"], "Архивов_с_типом": len(value["archives"])} for name, value in grouped.items()]  # Формирование обезличенной сводки типов исключений
    if records:  # Проверка наличия обнаруженных типов исключений
        pd.DataFrame(records).sort_values(["Архивов_с_типом", "Сообщений_в_выборке"], ascending=False).to_csv(ISSUES_PATH, index=False, encoding="utf-8-sig")  # Сохранение сводки по типам исключений
    return len(saved)  # Возврат количества обработанных архивов


def main():  # Основная функция выборочного облачного анализа
    CHECKPOINTS.mkdir(parents=True, exist_ok=True)  # Создание папки промежуточных результатов
    download_archive()  # Однократная загрузка внешнего ZIP с Яндекс Диска
    with zipfile.ZipFile(OUTER_PATH) as outer:  # Открытие каталога большого архива без полной распаковки
        nested, grouped = discover_nested(outer)  # Получение перечня вложенных ZIP и пользовательских папок
        print(f"Вложенных ZIP найдено: {len(nested)}, пользовательских папок: {len(grouped)}")  # Вывод фактической структуры данных
        if len(nested) == 0:  # Проверка наличия ожидаемых вложенных архивов
            raise ValueError("Внутри внешнего ZIP не найдены вложенные ZIP")  # Остановка при неожиданной структуре
        selected = select_archives(nested, grouped)  # Формирование разнообразной ограниченной выборки
        print(f"Архивов в выборке: {len(selected)}, ограничение {MAX_FILES_IN_ZIP} файлов и {MAX_BYTES_PER_FILE // 1024} КиБ на файл")  # Вывод параметров экономичного анализа
        for index, entry in enumerate(selected, start=1):  # Последовательный просмотр выбранных архивов
            code = short_hash(entry.filename)  # Получение обезличенного ключа архива
            checkpoint = CHECKPOINTS / f"{code}.json"  # Определение пути промежуточного результата
            if checkpoint.exists():  # Проверка уже сохранённого результата
                try:  # Начало проверки успешности предыдущего анализа
                    previous = json.loads(checkpoint.read_text(encoding="utf-8"))  # Чтение предыдущего результата
                    if previous["summary"]["Статус"] == "Успешно":  # Проверка успешного завершения архива
                        continue  # Пропуск уже обработанного ZIP
                except (ValueError, KeyError, OSError):  # Обработка неполного промежуточного результата
                    pass  # Повторная обработка архива с невалидным контрольным файлом
            row, issues = analyze_archive(outer, entry)  # Обработка ограниченной части выбранного вложенного ZIP
            temporary = checkpoint.with_suffix(".tmp")  # Подготовка промежуточного имени для безопасной записи
            temporary.write_text(json.dumps({"summary": row, "issues": issues}, ensure_ascii=False), encoding="utf-8")  # Сохранение рассчитанных показателей архива
            temporary.replace(checkpoint)  # Замена старого результата полностью записанным файлом
            save_results()  # Обновление итоговых таблиц после каждого архива
            print(f"{index}/{len(selected)}: {row['Статус']}, прочитано строк {row['Строк_прочитано']}, сигналов {row['Строк_сигнал']}")  # Вывод прогресса текущего ZIP
    total = save_results()  # Повторное сохранение итогов после завершения выборки
    print(f"Готово: обработано {total} ZIP, итоговый файл {SUMMARY_PATH.name}")  # Вывод имени файла для дальнейшего исследования
    if ISSUES_PATH.exists():  # Проверка наличия файла с классификацией типов исключений
        print(f"Дополнительный файл: {ISSUES_PATH.name}")  # Вывод имени дополнительного результата
    print("Примечание: исследована ограниченная выборка, выводы о всех архивных логах по ней делать нельзя")  # Напоминание об ограничении интерпретации


if __name__ == "__main__":  # Проверка запуска файла как самостоятельного скрипта
    main()  # Запуск выборочного исследования в Colab
