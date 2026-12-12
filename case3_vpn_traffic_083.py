# Этап 0.8.3 — проверка наличия измерений трафика в клиентских журналах
# Повторное использование той же выборки из 73 вложенных ZIP без распаковки всех логов

import csv  # Подключение чтения и записи небольших таблиц
import hashlib  # Подключение создания стабильных обезличенных кодов
import json  # Подключение сохранения результатов каждого архива
import re  # Подключение поиска текстовых признаков трафика
import shutil  # Подключение потокового копирования одного вложенного ZIP
import tempfile  # Подключение временного хранения отдельного вложенного ZIP
import zipfile  # Подключение работы с архивами без полной распаковки
from collections import defaultdict  # Подключение группировки количественных результатов
from pathlib import Path  # Подключение работы с файлами и каталогами

ROOT = Path('/content') if Path('/content').exists() else Path.cwd()  # Выбор рабочей папки Google Colab
OUTER_PATH = ROOT / 'case3_logs_outer.zip'  # Путь к загруженному ранее большому архиву
SAMPLE_PATH = ROOT / 'case3_logs_cloud_sample.csv'  # Сводка той же выборки из 73 ZIP
CHECKPOINTS = ROOT / 'case3_vpn_traffic_083_checkpoints'  # Каталог результатов отдельных архивов
SUMMARY_PATH = ROOT / 'case3_vpn_traffic_083_archives.csv'  # Итоговая таблица по архивам
INDICATORS_PATH = ROOT / 'case3_vpn_traffic_083_indicators.csv'  # Итоговая таблица текстовых признаков
STAGE_VERSION = 1  # Версия метода для проверки совместимости результатов
MAX_BYTES_PER_FILE = 512 * 1024  # Ограничение первого фрагмента файла до 512 КиБ
MAX_LINES_PER_FILE = 2500  # Ограничение количества строк каждого исследуемого файла
MAX_ACCESS_FILES = 2  # Максимум исследуемых журналов доступа из одного ZIP
MAX_OTHER_FILES = 2  # Максимум дополнительных файлов с подходящими именами

INDICATORS = ('Записи_accepted', 'Упоминания_TCP', 'Упоминания_UDP', 'Упоминания_DNS', 'Упоминания_proxy', 'Упоминания_direct', 'Строки_со_словами_о_трафике', 'Строки_с_явными_счётчиками_байт', 'Строки_с_лимитами_или_квотами', 'Строки_с_единицами_объёма')  # Названия проверяемых текстовых показателей
ACCESS_RE = re.compile(r'vpn[ _-]?access|access[ _-]?log', re.I)  # Поиск названий журналов подключения VPN
OTHER_NAME_RE = re.compile(r'traffic|bandwidth|quota|usage|bytes|transfer|statistics|(?:^|[_-])stats?(?:[_-]|\.)', re.I)  # Поиск других файлов, способных содержать статистику трафика
ACCEPT_RE = re.compile(r'\baccepted\b', re.I)  # Поиск подтверждённого события обработки соединения
TCP_RE = re.compile(r'\btcp\b|\btcp:', re.I)  # Поиск упоминаний TCP
UDP_RE = re.compile(r'\budp\b|\budp:', re.I)  # Поиск упоминаний UDP
DNS_RE = re.compile(r'\bdns\b|dnsOut|dnsQuery', re.I)  # Поиск признаков DNS-запросов
PROXY_RE = re.compile(r'\bproxy\b', re.I)  # Поиск направления через прокси
DIRECT_RE = re.compile(r'\bdirect(?:-v[46])?\b', re.I)  # Поиск прямых направлений соединения
TRAFFIC_WORD_RE = re.compile(r'\b(?:traffic|bandwidth|upload(?:ed)?|download(?:ed)?|uplink|downlink|rx_bytes|tx_bytes|bytes|quota|usage|data[_ -]?used|transfer(?:red)?)\b', re.I)  # Поиск явной лексики передачи данных
VOLUME_UNIT_RE = re.compile(r'(?<![A-Za-z0-9])\d+(?:[.,]\d+)?\s*(?:bytes?|KiB|MiB|GiB|TiB|KB|MB|GB|TB)\b', re.I)  # Поиск количества данных с единицей объёма
BYTE_FIELD_RE = re.compile(r'\b(?:rx[_ -]?bytes|tx[_ -]?bytes|bytes[_ -]?(?:up|down|in|out|sent|received|total)|total[_ -]?bytes|upload[_ -]?bytes|download[_ -]?bytes)\s*[:=]\s*\d+(?:[.,]\d+)?\b', re.I)  # Поиск явно подписанных числовых счётчиков байт
DIRECTION_UNIT_RE = re.compile(r'\b(?:upload(?:ed)?|download(?:ed)?|uplink|downlink|traffic|transferred|sent|received|data[_ -]?used|usage)\b.{0,25}?\d+(?:[.,]\d+)?\s*(?:bytes?|KiB|MiB|GiB|TiB|KB|MB|GB|TB)\b', re.I)  # Поиск направления передачи с числом и единицей объёма
LIMIT_RE = re.compile(r'\b(?:quota|remaining|daily[_ -]?limit|monthly[_ -]?limit|data[_ -]?limit|traffic[_ -]?limit|500\s*(?:MB|MiB)|15\s*(?:GB|GiB))\b', re.I)  # Поиск квот и ограничений на объём данных
TEXT_EXTENSIONS = {'.txt', '.log', '.csv', '.json', '.md'}  # Разрешённые форматы дополнительной статистики


def short_hash(value):  # Функция создания стабильного кода без раскрытия исходного пути
    return hashlib.sha256(value.encode('utf-8')).hexdigest()[:16]  # Возврат первых шестнадцати символов хеша


def choose_members(inner):  # Функция выбора целевых файлов по названиям из каталога ZIP
    members = [member for member in inner.infolist() if not member.is_dir()]  # Получение списка файлов без извлечения содержимого
    access = sorted((member for member in members if ACCESS_RE.search(Path(member.filename).name) and Path(member.filename).suffix.lower() in TEXT_EXTENSIONS), key=lambda member: member.filename)  # Выделение всех журналов доступа
    others = sorted((member for member in members if member not in access and OTHER_NAME_RE.search(Path(member.filename).name) and Path(member.filename).suffix.lower() in TEXT_EXTENSIONS), key=lambda member: member.filename)  # Поиск других файлов со статистическими названиями
    return len(members), access, others, access[:MAX_ACCESS_FILES], others[:MAX_OTHER_FILES]  # Возврат каталога и ограниченного набора для чтения


def inspect_file(inner, member):  # Функция анализа только начального фрагмента одного текстового файла
    with inner.open(member) as source:  # Открытие отдельного файла без извлечения на диск
        raw = source.read(MAX_BYTES_PER_FILE + 1)  # Чтение ограниченного фрагмента и байта для проверки усечения
    clipped = len(raw) > MAX_BYTES_PER_FILE  # Проверка превышения ограничения по размеру фрагмента
    content = raw[:MAX_BYTES_PER_FILE].decode('utf-8-sig', errors='replace')  # Декодирование прочитанного фрагмента с заменой повреждённых символов
    lines = content.splitlines()  # Разделение фрагмента на отдельные строки
    if len(lines) > MAX_LINES_PER_FILE:  # Проверка ограничения количества строк
        clipped = True  # Отметка неполного чтения файла
        lines = lines[:MAX_LINES_PER_FILE]  # Сохранение только разрешённого числа строк
    counts = {name: 0 for name in INDICATORS}  # Подготовка счётчиков по текстовым признакам
    for line in lines:  # Просмотр каждой прочитанной строки без сохранения адресов и идентификаторов
        counts['Записи_accepted'] += bool(ACCEPT_RE.search(line))  # Учёт текстовых событий принятого соединения
        counts['Упоминания_TCP'] += bool(TCP_RE.search(line))  # Учёт строки с TCP
        counts['Упоминания_UDP'] += bool(UDP_RE.search(line))  # Учёт строки с UDP
        counts['Упоминания_DNS'] += bool(DNS_RE.search(line))  # Учёт строки с DNS
        counts['Упоминания_proxy'] += bool(PROXY_RE.search(line))  # Учёт строки с прокси
        counts['Упоминания_direct'] += bool(DIRECT_RE.search(line))  # Учёт строки с прямым соединением
        counts['Строки_со_словами_о_трафике'] += bool(TRAFFIC_WORD_RE.search(line))  # Учёт словесных признаков статистики трафика
        counts['Строки_с_явными_счётчиками_байт'] += bool(BYTE_FIELD_RE.search(line) or DIRECTION_UNIT_RE.search(line))  # Учёт явно записанных числовых объёмов передачи
        counts['Строки_с_лимитами_или_квотами'] += bool(LIMIT_RE.search(line))  # Учёт явных квот на использование данных
        counts['Строки_с_единицами_объёма'] += bool(VOLUME_UNIT_RE.search(line))  # Учёт чисел с единицами объёма
    return {'Строк': len(lines), 'Байт_фрагмента': min(len(raw), MAX_BYTES_PER_FILE), 'Фрагмент_ограничен': int(clipped), 'Показатели': counts}  # Возврат агрегатов без исходного текста


def empty_row(archive_code, user_code):  # Функция подготовки полной строки результата отдельного архива
    row = {'Архив_код': archive_code, 'Пользователь_код': user_code, 'Статус': 'Успешно', 'Файлов_в_ZIP': 0, 'VPN_access_файлов_найдено': 0, 'VPN_access_файлов_прочитано': 0, 'VPN_access_строк': 0, 'VPN_access_байт_фрагментов': 0, 'VPN_access_фрагментов_ограничено': 0, 'Других_файлов_с_названиями_о_трафике': 0, 'Других_файлов_прочитано': 0, 'Других_файлов_строк': 0, 'Других_фрагментов_ограничено': 0}  # Подготовка счётчиков файлов и объёма чтения
    for prefix in ('VPN_access_', 'Другие_'):  # Подготовка показателей двух типов файлов
        for name in INDICATORS:  # Просмотр всех признаков для каждой группы
            row[prefix + name] = 0  # Установка исходного нулевого значения
    return row  # Возврат готовой строки результата


def analyze_archive(outer, entry, user_code):  # Функция анализа одного вложенного ZIP без полной распаковки
    row = empty_row(short_hash(entry.filename), user_code)  # Создание идентификаторов и пустых счётчиков
    try:  # Начало обработки возможных ошибок ZIP
        with tempfile.SpooledTemporaryFile(max_size=8 * 1024**2) as buffer:  # Создание временного буфера одного вложенного архива
            with outer.open(entry) as source:  # Открытие вложенного ZIP как файла внешнего архива
                shutil.copyfileobj(source, buffer, length=1024 * 1024)  # Последовательное копирование только одного вложенного ZIP
            buffer.seek(0)  # Возврат к началу временного буфера
            with zipfile.ZipFile(buffer) as inner:  # Открытие каталога вложенного ZIP без распаковки
                members_count, access, others, chosen_access, chosen_others = choose_members(inner)  # Поиск подходящих имён файлов
                row['Файлов_в_ZIP'] = members_count  # Учёт всех файлов во вложенном архиве
                row['VPN_access_файлов_найдено'] = len(access)  # Учёт наличия журналов доступа
                row['Других_файлов_с_названиями_о_трафике'] = len(others)  # Учёт названий дополнительных файлов
                for prefix, chosen in (('VPN_access_', chosen_access), ('Другие_', chosen_others)):  # Обход двух ограниченных групп файлов
                    for member in chosen:  # Просмотр небольшого числа целевых файлов
                        result = inspect_file(inner, member)  # Анализ первого фрагмента выбранного файла
                        if prefix == 'VPN_access_':  # Проверка группы журнала доступа
                            row['VPN_access_файлов_прочитано'] += 1  # Учёт обработанного журнала доступа
                            row['VPN_access_строк'] += result['Строк']  # Учёт прочитанных строк журнала доступа
                            row['VPN_access_байт_фрагментов'] += result['Байт_фрагмента']  # Учёт объёма изученных фрагментов
                            row['VPN_access_фрагментов_ограничено'] += result['Фрагмент_ограничен']  # Учёт неполных журналов доступа
                        else:  # Обработка дополнительной статистической документации
                            row['Других_файлов_прочитано'] += 1  # Учёт обработанного дополнительного файла
                            row['Других_файлов_строк'] += result['Строк']  # Учёт прочитанных строк дополнительного файла
                            row['Других_фрагментов_ограничено'] += result['Фрагмент_ограничен']  # Учёт неполных дополнительных файлов
                        for name in INDICATORS:  # Перенос диагностических счётчиков в строку архива
                            row[prefix + name] += result['Показатели'][name]  # Суммирование признака в выбранной группе файлов
    except Exception as error:  # Обработка повреждения или недоступности конкретного ZIP
        row['Статус'] = f'Ошибка: {type(error).__name__}'  # Запись типа сбоя без пользовательских данных
    return {'version': STAGE_VERSION, 'summary': row}  # Возврат результата для безопасного сохранения


def save_results(selected_codes):  # Функция сборки результатов только заданной выборки из 73 архивов
    rows = []  # Создание списка строк по архивам
    for code in sorted(selected_codes):  # Просмотр ровно тех архивов, которые указаны в исходной выборке
        checkpoint = CHECKPOINTS / f'{code}.json'  # Определение имени сохранённого результата
        if not checkpoint.exists():  # Проверка отсутствия результата по архиву
            continue  # Пропуск пока необработанного архива
        try:  # Начало проверки промежуточного результата
            content = json.loads(checkpoint.read_text(encoding='utf-8'))  # Загрузка агрегированных счётчиков
            if content.get('version') != STAGE_VERSION:  # Проверка версии программы
                continue  # Исключение результата другого алгоритма
            if content['summary']['Архив_код'] != code:  # Проверка согласованности ключа архива
                continue  # Исключение неподходящего результата
            rows.append(content['summary'])  # Добавление проверенной строки в таблицу
        except (OSError, ValueError, KeyError, TypeError):  # Обработка незавершённого или испорченного файла
            continue  # Пропуск повреждённого результата
    if not rows:  # Проверка наличия хотя бы одного обработанного архива
        return 0  # Возврат без формирования пустого CSV
    with open(SUMMARY_PATH, 'w', encoding='utf-8-sig', newline='') as destination:  # Открытие итоговой таблицы по архивам
        writer = csv.DictWriter(destination, fieldnames=list(rows[0]))  # Создание CSV с названиями полей
        writer.writeheader()  # Запись заголовка таблицы
        writer.writerows(rows)  # Запись агрегированных строк архивов
    indicators = []  # Подготовка сводки по группам файлов и текстовым признакам
    for prefix, group in (('VPN_access_', 'vpn_access_log'), ('Другие_', 'Дополнительные_файлы')):  # Разделение признаков по источнику
        for name in INDICATORS:  # Последовательный просмотр всех признаков
            positive = [row for row in rows if row['Статус'] == 'Успешно' and row[prefix + name] > 0]  # Поиск архивов с данным признаком
            indicators.append({'Группа_файлов': group, 'Индикатор': name, 'Строк': sum(row[prefix + name] for row in positive), 'Архивов_с_признаком': len(positive), 'Пользовательских_папок_с_признаком': len({row['Пользователь_код'] for row in positive})})  # Создание агрегата по признаку
    with open(INDICATORS_PATH, 'w', encoding='utf-8-sig', newline='') as destination:  # Открытие таблицы агрегированных признаков
        writer = csv.DictWriter(destination, fieldnames=list(indicators[0]))  # Подготовка заголовков итоговой таблицы
        writer.writeheader()  # Запись заголовков CSV
        writer.writerows(indicators)  # Запись результатов по всем признакам
    return len(rows)  # Возврат количества сохранённых архивов


def main():  # Основная функция проверки журналов VPN
    if not OUTER_PATH.exists():  # Проверка сохранённого внешнего архива
        raise FileNotFoundError('Большой ZIP отсутствует в текущей среде Colab, анализ не запущен')  # Прекращение без автоматической загрузки
    if not SAMPLE_PATH.exists():  # Проверка предыдущего списка выбранных архивов
        raise FileNotFoundError('Не найдена таблица case3_logs_cloud_sample.csv из этапа 0.8.1')  # Прекращение без повторного отбора пользователей
    with open(SAMPLE_PATH, 'r', encoding='utf-8-sig', newline='') as source:  # Открытие прошлой сводки
        source_rows = list(csv.DictReader(source))  # Чтение списка ранее выбранных ZIP
    sample_map = {row['Архив_код']: row['Пользователь_код'] for row in source_rows if row['Статус'] == 'Успешно'}  # Создание соответствия архивов пользовательским папкам
    if len(source_rows) != 73 or len(sample_map) != 73:  # Проверка воспроизводимости прежней выборки
        raise ValueError('Ожидалось ровно 73 успешно обработанных уникальных архива из предыдущей выборки')  # Прекращение при неожиданном составе входных данных
    CHECKPOINTS.mkdir(parents=True, exist_ok=True)  # Создание каталога для сохранения промежуточных результатов
    with zipfile.ZipFile(OUTER_PATH) as outer:  # Открытие ранее загруженного архива без полной распаковки
        nested = [entry for entry in outer.infolist() if not entry.is_dir() and entry.filename.lower().endswith('.zip')]  # Получение списка всех вложенных архивов по метаданным
        selected = sorted((entry for entry in nested if short_hash(entry.filename) in sample_map), key=lambda entry: entry.filename)  # Отбор тех же 73 ZIP по прежним хешам
        if len(selected) != 73:  # Проверка полноты поиска архивов
            raise ValueError(f'В архиве найдено {len(selected)} из 73 ранее выбранных ZIP')  # Сообщение о недостающих архивах
        print(f'Найдено {len(nested)} вложенных ZIP, изучаем те же {len(selected)} архива')  # Вывод размера и состава выборки
        print(f'Читаем только vpn_access и файлы со статистическими названиями, не более {MAX_BYTES_PER_FILE // 1024} КиБ и {MAX_LINES_PER_FILE} строк каждого')  # Вывод ограничений нагрузки
        for index, entry in enumerate(selected, start=1):  # Последовательный просмотр выбранных архивов
            code = short_hash(entry.filename)  # Получение обезличенного кода архива
            checkpoint = CHECKPOINTS / f'{code}.json'  # Подготовка пути промежуточного файла
            if checkpoint.exists():  # Проверка результата предыдущего запуска
                try:  # Начало проверки сохранённых данных
                    prior = json.loads(checkpoint.read_text(encoding='utf-8'))  # Чтение сохранённой записи
                    if prior.get('version') == STAGE_VERSION and prior['summary']['Статус'] == 'Успешно':  # Проверка возможности пропуска архива
                        continue  # Пропуск уже успешно обработанного архива
                except (OSError, ValueError, KeyError, TypeError):  # Обработка незавершённого результата
                    pass  # Повторный анализ текущего архива
            payload = analyze_archive(outer, entry, sample_map[code])  # Ограниченное чтение выбранных текстовых журналов
            temporary = checkpoint.with_suffix('.tmp')  # Подготовка временного имени результата
            temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding='utf-8')  # Сохранение агрегатов после архива
            temporary.replace(checkpoint)  # Атомарное обновление сохранённых данных
            row = payload['summary']  # Получение кратких показателей текущего архива
            print(f"{index}/{len(selected)}: {row['Статус']}, access-файлов {row['VPN_access_файлов_прочитано']}, строк {row['VPN_access_строк']}, явных счётчиков {row['VPN_access_Строки_с_явными_счётчиками_байт']}")  # Вывод компактного прогресса
            if index % 10 == 0:  # Проверка необходимости промежуточной сборки итогов
                save_results(sample_map)  # Обновление CSV без потери выполненной работы
    total = save_results(sample_map)  # Формирование окончательных таблиц
    print(f'Готово: результаты {total} ZIP в файле {SUMMARY_PATH.name}')  # Вывод первого имени результата
    print(f'Агрегированные признаки: {INDICATORS_PATH.name}')  # Вывод второго имени результата
    print('Ограничение: проверены только начала выбранных файлов, отсутствие счётчиков во всей системе не доказано')  # Предупреждение об ограничении метода


if __name__ == '__main__':  # Проверка запуска файла как самостоятельного скрипта
    main()  # Выполнение ограниченного выборочного анализа
