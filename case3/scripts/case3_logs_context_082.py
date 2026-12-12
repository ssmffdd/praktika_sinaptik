# Этап 0.8.2 — углублённое изучение ошибок в тех же выбранных клиентских логах
# Исходный внешний архив и сводка этапа 0.8.1 должны находиться в текущей среде Colab

import csv  # Подключение инструментов для чтения предыдущей сводки и записи результатов
import hashlib  # Подключение создания обезличенных ключей
import json  # Подключение сохранения промежуточных результатов по архивам
import re  # Подключение поиска текстовых диагностических признаков
import shutil  # Подключение копирования вложенного архива во временный файл
import tempfile  # Подключение ограниченного временного хранения ZIP
import zipfile  # Подключение чтения вложенных ZIP без полной распаковки
from collections import Counter, defaultdict  # Подключение счётчиков и группировки признаков
from pathlib import Path  # Подключение работы с путями файлов
import pandas as pd  # Подключение сохранения агрегированных таблиц

ROOT = Path('/content') if Path('/content').exists() else Path.cwd()  # Определение рабочей папки облачного анализа
OUTER_PATH = ROOT / 'case3_logs_outer.zip'  # Путь к ранее загруженному архиву объёмом около пяти гигабайт
SAMPLE_PATH = ROOT / 'case3_logs_cloud_sample.csv'  # Путь к результатам выборки этапа 0.8.1
CHECKPOINTS = ROOT / 'case3_logs_context_082_checkpoints'  # Папка результатов по отдельным вложенным архивам
SUMMARY_PATH = ROOT / 'case3_logs_context_082_archives.csv'  # Путь к сводке диагностических признаков по архивам
PATTERNS_PATH = ROOT / 'case3_logs_context_082_patterns.csv'  # Путь к сводке типов ошибок и функциональных областей
MAX_FILES_IN_ZIP = 5  # Ограничение количества файлов из каждого вложенного ZIP
MAX_BYTES_PER_FILE = 256 * 1024  # Ограничение прочитанного текста из одного выбранного файла
MAX_LINES_PER_FILE = 1200  # Ограничение количества строк из выбранного файла
STAGE_VERSION = 1  # Версия правил расчёта для проверки сохранённых результатов

DIO_RE = re.compile(r'\bDioException\b', re.I)  # Поиск конкретного типа исключения HTTP-клиента
TIMEOUT_RE = re.compile(r'\bTimeoutException\b', re.I)  # Поиск конкретного исключения превышения ожидания
SOCKET_RE = re.compile(r'\bSocketException\b', re.I)  # Поиск конкретного исключения сетевого сокета
WEBSOCKET_RE = re.compile(r'\bWebSocketChannelException\b', re.I)  # Поиск конкретного исключения WebSocket
VPN_RE = re.compile(r'\b(vpn|xray|vless|wireguard|tun2socks|proxy|tunnel)\b', re.I)  # Поиск названий VPN и сетевых туннелей
FAIL_RE = re.compile(r'\b(exception|error|failed|failure|crash|timeout|timed\s*out|refused|denied|disconnected|unavailable|fatal)\b|ошибка|не удалось', re.I)  # Поиск явных текстовых признаков неполадки
LEVEL_RE = re.compile(r'(?<!\S)\[(E|W|ERROR|WARN)\](?=\s|$)', re.I)  # Поиск обозначений ошибки и предупреждения приложения
TAG_RE = re.compile(r'\[([A-Za-z][A-Za-z0-9_:\.-]{1,39})\]')  # Поиск коротких меток функциональных компонентов
PLATFORM_RE = re.compile(r'Running on Os\.([A-Za-z]+)', re.I)  # Поиск платформы приложения
VERSION_RE = re.compile(r'App version\s+([A-Za-z0-9._-]+)', re.I)  # Поиск версии приложения
HTTP_CODE_RE = re.compile(r'(?:status\s*code|statusCode|http\s*(?:status)?|response\s*status)\s*[:=\-]?\s*([45]\d{2})\b', re.I)  # Поиск явно записанных кодов HTTP 4xx и 5xx
MODULES = {'remoteconfig', 'vpn', 'auth', 'authentication', 'bootstrap', 'splashbloc', 'connection', 'connections', 'network', 'api', 'payment', 'billing', 'subscription', 'proxy', 'websocket', 'profile', 'login', 'socket', 'tunnel', 'config', 'xray', 'firebase'}  # Список наиболее понятных компонентов приложения


def short_hash(value):  # Функция получения устойчивого обезличенного идентификатора
    return hashlib.sha256(value.encode('utf-8')).hexdigest()[:16]  # Возврат короткого хеша исходного текста


def select_members(inner):  # Функция повторения правил отбора файлов из этапа 0.8.1
    members = [item for item in inner.infolist() if not item.is_dir()]  # Получение всех файлов вложенного архива
    logs = sorted((item for item in members if item.filename.lower().endswith('.log')), key=lambda item: item.filename)  # Выбор журналов приложения
    diagnostics = sorted((item for item in members if item.filename.lower().endswith('.txt') and 'vpn_access' not in Path(item.filename).name.lower()), key=lambda item: ('error' not in item.filename.lower(), item.filename))  # Поиск текстовой диагностики без сетевых access-журналов
    markdown = sorted((item for item in members if item.filename.lower().endswith('.md')), key=lambda item: item.filename)  # Поиск диагностических Markdown
    chosen = []  # Создание набора файлов для ограниченного анализа
    for position in sorted({0, len(logs) // 2, len(logs) - 1}) if logs else []:  # Повторный выбор первого, среднего и последнего журнала
        chosen.append(logs[position])  # Добавление выбранного журнала приложения
    if diagnostics:  # Проверка наличия текстового журнала диагностики
        chosen.append(diagnostics[0])  # Добавление одного текстового файла
    if markdown:  # Проверка наличия диагностического Markdown
        chosen.append(markdown[0])  # Добавление одного диагностического файла
    return members, chosen[:MAX_FILES_IN_ZIP]  # Ограничение до пяти файлов из одного ZIP


def detect_types(line):  # Функция определения целевых признаков ошибки в отдельной строке
    matched = []  # Создание списка признаков с возможными пересечениями
    if DIO_RE.search(line):  # Проверка исключения HTTP-клиента
        matched.append('DioException')  # Учёт соответствующего типа
    if TIMEOUT_RE.search(line):  # Проверка исключения превышения ожидания
        matched.append('TimeoutException')  # Учёт соответствующего типа
    if SOCKET_RE.search(line):  # Проверка исключения сокета
        matched.append('SocketException')  # Учёт соответствующего типа
    if WEBSOCKET_RE.search(line):  # Проверка исключения WebSocket
        matched.append('WebSocketChannelException')  # Учёт соответствующего типа
    if VPN_RE.search(line) and (LEVEL_RE.search(line) or FAIL_RE.search(line)):  # Проверка явного диагностического сигнала с упоминанием VPN
        matched.append('VPN_диагностический_сигнал')  # Учёт технической записи, связанной с VPN
    return matched  # Возврат всех обнаруженных типов для данной строки


def detect_module(line, neighbors):  # Функция определения компонента по сообщению и соседнему контексту
    for text in [line] + neighbors:  # Поиск приоритетно в самой строке, затем рядом
        for tag in TAG_RE.findall(text):  # Просмотр обозначенных компонентов журнала
            if tag.lower() in MODULES:  # Проверка понятной функциональной метки
                return tag  # Возврат исходного названия компонента
    if VPN_RE.search(line):  # Проверка наличия VPN в исходной строке
        return 'VPN_контекст'  # Возврат обобщённого сетевого компонента
    if DIO_RE.search(line) or HTTP_CODE_RE.search(line):  # Проверка наличия признака HTTP-клиента
        return 'HTTP_контекст'  # Возврат обобщённого контекста API
    if WEBSOCKET_RE.search(line):  # Проверка явного исключения WebSocket
        return 'WebSocket_контекст'  # Возврат обобщённого контекста WebSocket
    return 'Компонент_не_определён'  # Указание на отсутствие убедительной метки компонента


def detect_marker(line, neighbors):  # Функция определения текстового признака состояния без утверждения причины
    context = line  # Проверка маркера только в исходной строке для исключения переноса чужой ошибки из соседних сообщений
    http_match = HTTP_CODE_RE.search(context)  # Поиск явного кода ответа HTTP
    if http_match:  # Проверка наличия кода HTTP
        return 'HTTP_5xx' if http_match.group(1).startswith('5') else 'HTTP_4xx'  # Выделение группы ответа сервера
    if re.search(r'\b(dns|host lookup|resolve host|name resolution|nodename nor servname)\b', context, re.I):  # Проверка признаков разрешения имени
        return 'DNS_маркер'  # Сохранение наблюдаемого признака DNS
    if re.search(r'\b(ssl|tls|certificate|handshake)\b', context, re.I):  # Проверка признаков защищённого соединения
        return 'TLS_SSL_маркер'  # Сохранение наблюдаемого признака TLS или SSL
    if re.search(r'timed?\s*out|timeout|deadline exceeded', context, re.I):  # Проверка превышения времени ожидания
        return 'Тайм-аут_маркер'  # Сохранение наблюдаемого признака тайм-аута
    if re.search(r'connection refused|connection reset|broken pipe|network unreachable|no route to host|connection closed', context, re.I):  # Проверка признаков отказа или разрыва соединения
        return 'Сетевое_соединение_маркер'  # Сохранение наблюдаемого признака соединения
    if WEBSOCKET_RE.search(context):  # Проверка признака WebSocket
        return 'WebSocket_маркер'  # Сохранение признака WebSocket
    return 'Условие_по_тексту_не_уточнено'  # Отсутствие подробного признака в выбранном контексте


def anonymize_example(line):  # Функция сокращения и обезличивания одного примера сообщения
    result = line.strip()  # Удаление внешних пробелов
    result = re.sub(r'(?i)bearer\s+\S+', 'Bearer <СКРЫТО>', result)  # Маскирование токена авторизации
    result = re.sub(r'(?i)(token|password|secret|apikey|api_key)\s*[:=]\s*\S+', r'\1=<СКРЫТО>', result)  # Маскирование чувствительных параметров
    result = re.sub(r'https?://[^\s\]\)]+', '<URL>', result, flags=re.I)  # Маскирование URL и параметров запроса
    result = re.sub(r'\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b', '<EMAIL>', result)  # Маскирование электронной почты
    result = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', '<IP>', result)  # Маскирование IPv4-адресов
    result = re.sub(r'\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b', '<UUID>', result, flags=re.I)  # Маскирование UUID
    result = re.sub(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?\b', '<ВРЕМЯ>', result)  # Маскирование временных меток
    result = re.sub(r'\b\d{7,}\b', '<ЧИСЛО>', result)  # Маскирование длинных числовых значений
    result = re.sub(r'(?i)(?:[A-Z]:\\|/home/|/Users/|/storage/|/data/)[^\s\]\)]+', '<ПУТЬ>', result)  # Маскирование типовых файловых путей
    result = re.sub(r'\s+', ' ', result).strip()  # Приведение пробелов к единому виду
    return result[:220]  # Ограничение длины сохраняемого примера


def normalized_signature(line, signal_type):  # Функция создания приближённой сигнатуры повторяющегося сообщения
    result = anonymize_example(line).casefold()  # Подготовка обезличенного текста для сопоставления
    result = re.sub(r'\b\d+(?:\.\d+)?\b', '<N>', result)  # Маскирование оставшихся числовых параметров
    result = re.sub(r'\s+', ' ', result)  # Нормализация пробелов сообщения
    return short_hash(signal_type + '|' + result)  # Возврат устойчивого хеша нормализованной строки


def analyze_archive(outer, entry):  # Функция чтения ограниченного контекста одного выбранного вложенного ZIP
    archive_code = short_hash(entry.filename)  # Создание обезличенного ключа вложенного архива
    user_code = short_hash(entry.filename.replace('\\', '/').split('/')[-2])  # Создание обезличенного ключа пользовательской папки
    row = {'Архив_код': archive_code, 'Пользователь_код': user_code, 'Статус': 'Успешно', 'Файлов_в_ZIP': 0, 'Файлов_выбрано': 0, 'Строк_прочитано': 0, 'Строк_с_целевыми_сигналами': 0, 'DioException': 0, 'TimeoutException': 0, 'SocketException': 0, 'WebSocketChannelException': 0, 'VPN_диагностический_сигнал': 0, 'Повторных_строк_по_сигнатуре': 0, 'Платформы': '', 'Версии': ''}  # Подготовка агрегатов текущего архива
    pattern_counts = Counter()  # Подготовка счётчиков сочетаний типа, компонента и маркера
    pattern_files = defaultdict(set)  # Подготовка множеств файлов для каждого сочетания
    pattern_examples = {}  # Подготовка одного обезличенного примера на сочетание
    platforms = set()  # Подготовка названий обнаруженных платформ
    versions = set()  # Подготовка обнаруженных версий приложения
    try:  # Начало безопасной обработки вложенного архива
        with tempfile.SpooledTemporaryFile(max_size=8 * 1024**2) as buffer:  # Создание временного буфера с переносом больших архивов на диск
            with outer.open(entry) as source:  # Открытие ZIP внутри внешнего архива
                shutil.copyfileobj(source, buffer, length=1024 * 1024)  # Последовательное копирование одного вложенного ZIP
            buffer.seek(0)  # Возврат к началу вложенного ZIP
            with zipfile.ZipFile(buffer) as inner:  # Открытие каталога вложенного ZIP
                members, selected = select_members(inner)  # Повторение прежнего отбора диагностических файлов
                row['Файлов_в_ZIP'] = len(members)  # Сохранение числа файлов во вложенном ZIP
                row['Файлов_выбрано'] = len(selected)  # Сохранение числа выбранных файлов
                for item in selected:  # Последовательный просмотр отобранных файлов
                    file_code = short_hash(archive_code + '|' + item.filename)  # Создание обезличенного ключа файла
                    with inner.open(item) as source:  # Открытие только одного выбранного файла
                        chunk = source.read(MAX_BYTES_PER_FILE)  # Чтение ограниченного фрагмента файла
                    lines = chunk.decode('utf-8-sig', errors='replace').splitlines()[:MAX_LINES_PER_FILE]  # Получение ограниченного количества текстовых строк
                    row['Строк_прочитано'] += len(lines)  # Учёт изученных строк выбранного файла
                    seen_signatures = set()  # Подготовка сигнатур сообщений только в текущем файле
                    for index, line in enumerate(lines):  # Последовательный просмотр ограниченного текстового фрагмента
                        platforms.update(match.lower() for match in PLATFORM_RE.findall(line))  # Сохранение названий платформ из логов
                        versions.update(VERSION_RE.findall(line))  # Сохранение версий приложения из логов
                        types = detect_types(line)  # Определение целевых диагностических признаков
                        if not types:  # Проверка отсутствия интересующих признаков
                            continue  # Пропуск обычной строки журнала
                        row['Строк_с_целевыми_сигналами'] += 1  # Учёт строки с хотя бы одним целевым признаком
                        neighbors = lines[max(0, index - 2):index] + lines[index + 1:index + 3]  # Получение двух соседних строк с каждой стороны
                        module = detect_module(line, neighbors)  # Определение компонента приложения по контексту
                        marker = detect_marker(line, neighbors)  # Определение наблюдаемого текстового маркера
                        example = anonymize_example(line)  # Подготовка обезличенного примера сообщения
                        for signal_type in types:  # Учёт каждого целевого типа с возможными пересечениями
                            row[signal_type] += 1  # Увеличение счётчика выбранного типа
                            key = (signal_type, module, marker)  # Определение агрегированного сочетания признаков
                            pattern_counts[key] += 1  # Подсчёт строки в соответствующей группе
                            pattern_files[key].add(file_code)  # Учёт файла, в котором встретилось сочетание
                            if key not in pattern_examples:  # Проверка отсутствия примера для текущей группы
                                pattern_examples[key] = example  # Сохранение одного обезличенного сообщения
                            signature = normalized_signature(line, signal_type)  # Получение текстовой сигнатуры сообщения
                            signature_key = (file_code, signal_type, signature)  # Определение сигнатуры в пределах одного файла
                            if signature_key in seen_signatures:  # Проверка повтора сходного текста в этом же файле
                                row['Повторных_строк_по_сигнатуре'] += 1  # Подсчёт повторной строки без трактовки как нового инцидента
                            else:  # Обработка первого появления сигнатуры в файле
                                seen_signatures.add(signature_key)  # Сохранение новой сигнатуры
        row['Платформы'] = ' | '.join(sorted(platforms))  # Запись обнаруженных платформ
        row['Версии'] = ' | '.join(sorted(versions))  # Запись обнаруженных версий приложения
    except Exception as error:  # Обработка возможной ошибки чтения одного вложенного архива
        row['Статус'] = f'Ошибка: {type(error).__name__}'  # Сохранение типа ошибки без исходных личных сведений
    patterns = [{'Тип_сигнала': key[0], 'Компонент': key[1], 'Текстовый_маркер': key[2], 'Строк': amount, 'Файлов': len(pattern_files[key]), 'Обезличенный_пример': pattern_examples[key]} for key, amount in pattern_counts.items()]  # Подготовка агрегированных типов сообщений внутри архива
    return {'version': STAGE_VERSION, 'summary': row, 'patterns': patterns}  # Возврат сводки и контекста текущего архива


def save_results():  # Функция обновления двух итоговых CSV из сохранённых результатов архивов
    archive_rows = []  # Подготовка таблицы по выбранным архивам
    grouped = defaultdict(lambda: {'count': 0, 'files': 0, 'archives': set(), 'users': set(), 'example': ''})  # Создание счётчиков сочетаний диагностических признаков
    for checkpoint in sorted(CHECKPOINTS.glob('*.json')):  # Последовательное чтение промежуточных результатов
        try:  # Начало проверки сохранённого файла архива
            content = json.loads(checkpoint.read_text(encoding='utf-8'))  # Восстановление агрегированных данных архива
            if content.get('version') != STAGE_VERSION:  # Проверка версии алгоритма
                continue  # Исключение результатов несовместимой версии
            summary = content['summary']  # Получение строки архива
            archive_rows.append(summary)  # Добавление строки в итоговую таблицу
            if summary['Статус'] != 'Успешно':  # Проверка успешности обработки архива
                continue  # Исключение неполных результатов из сводки признаков
            for pattern in content['patterns']:  # Просмотр типов сообщений в обработанном архиве
                key = (pattern['Тип_сигнала'], pattern['Компонент'], pattern['Текстовый_маркер'])  # Получение агрегированного сочетания
                target = grouped[key]  # Получение счётчиков сочетания
                target['count'] += pattern['Строк']  # Подсчёт всех сообщений сочетания
                target['files'] += pattern['Файлов']  # Подсчёт файлов в разных независимых архивах
                target['archives'].add(summary['Архив_код'])  # Подсчёт архивов с наблюдаемым сочетанием
                target['users'].add(summary['Пользователь_код'])  # Подсчёт разных папок пользователей
                if not target['example']:  # Проверка отсутствия ранее сохранённого примера
                    target['example'] = pattern['Обезличенный_пример']  # Сохранение первого обезличенного примера
        except (OSError, ValueError, KeyError, TypeError):  # Обработка неполного промежуточного файла
            continue  # Пропуск повреждённого файла результата
    if archive_rows:  # Проверка наличия обработанных вложенных архивов
        pd.DataFrame(archive_rows).sort_values('Архив_код').to_csv(SUMMARY_PATH, index=False, encoding='utf-8-sig')  # Сохранение сводки по архивам
    pattern_rows = [{'Тип_сигнала': key[0], 'Компонент': key[1], 'Текстовый_маркер': key[2], 'Строк': value['count'], 'Файлов': value['files'], 'Архивов': len(value['archives']), 'Пользовательских_папок': len(value['users']), 'Обезличенный_пример': value['example']} for key, value in grouped.items()]  # Создание строк сводки диагностических сочетаний
    if pattern_rows:  # Проверка наличия диагностических признаков
        pd.DataFrame(pattern_rows).sort_values(['Архивов', 'Строк'], ascending=False).to_csv(PATTERNS_PATH, index=False, encoding='utf-8-sig')  # Сохранение сводки по типам и компонентам
    return len(archive_rows)  # Возврат количества обработанных вложенных архивов


def main():  # Основная функция адресного анализа уже выбранных клиентских логов
    if not OUTER_PATH.exists():  # Проверка наличия ранее загруженного архива в облачной среде
        raise FileNotFoundError('Внешний архив отсутствует в Colab, среда могла перезапуститься — не запускай полный анализ, сначала восстанови только загрузку ZIP')  # Сообщение о необходимости восстановить архив
    if not SAMPLE_PATH.exists():  # Проверка наличия файла результатов предыдущей выборки
        raise FileNotFoundError('Не найден case3_logs_cloud_sample.csv, загрузи полученный на прошлом этапе небольшой CSV в Colab')  # Сообщение о необходимости восстановить сводку
    with open(SAMPLE_PATH, 'r', encoding='utf-8-sig', newline='') as source:  # Открытие сводки ранее выбранных архивов
        selected_rows = list(csv.DictReader(source))  # Чтение маленькой таблицы результатов выборки
    selected_codes = {row['Архив_код'] for row in selected_rows if row['Статус'] == 'Успешно'}  # Отбор кодов успешно исследованных архивов
    if len(selected_codes) != 73 or len(selected_rows) != 73:  # Проверка ожидаемого размера предыдущей выборки
        raise ValueError('Ожидалось 73 успешных архивных записи из этапа 0.8.1')  # Сообщение о несоответствии предыдущей сводки
    CHECKPOINTS.mkdir(parents=True, exist_ok=True)  # Создание папки промежуточных результатов этапа 0.8.2
    with zipfile.ZipFile(OUTER_PATH) as outer:  # Открытие внешнего ZIP без распаковки его содержимого
        nested = [entry for entry in outer.infolist() if not entry.is_dir() and entry.filename.lower().endswith('.zip')]  # Получение каталога всех вложенных архивов
        selected = sorted((entry for entry in nested if short_hash(entry.filename) in selected_codes), key=lambda entry: entry.filename)  # Восстановление точно тех же 73 ZIP по обезличенным ключам
        if len(selected) != 73:  # Проверка полноты восстановления архивов
            raise ValueError(f'В архиве удалось найти только {len(selected)} из 73 ранее выбранных ZIP')  # Сообщение о несоответствии состава выборки
        print(f'Найдено {len(nested)} вложенных ZIP, для анализа выбраны те же {len(selected)} архива')  # Вывод количества архивов для обработки
        print(f'Ограничение: до {MAX_FILES_IN_ZIP} файлов, до {MAX_BYTES_PER_FILE // 1024} КиБ и {MAX_LINES_PER_FILE} строк на файл')  # Вывод параметров экономичного чтения
        for position, entry in enumerate(selected, start=1):  # Последовательная обработка выбранных вложенных архивов
            code = short_hash(entry.filename)  # Создание кода текущего архива
            checkpoint = CHECKPOINTS / f'{code}.json'  # Определение пути промежуточного результата
            if checkpoint.exists():  # Проверка предыдущего выполнения текущего архива
                try:  # Начало проверки готового результата
                    previous = json.loads(checkpoint.read_text(encoding='utf-8'))  # Чтение сохранённого результата
                    if previous.get('version') == STAGE_VERSION and previous['summary']['Статус'] == 'Успешно':  # Проверка успешного результата совместимой версии
                        continue  # Пропуск уже обработанного архива
                except (OSError, ValueError, KeyError, TypeError):  # Обработка повреждённого результата
                    pass  # Повторное чтение архива вместо ошибочного пропуска
            payload = analyze_archive(outer, entry)  # Чтение ограниченных диагностических фрагментов архива
            temporary = checkpoint.with_suffix('.tmp')  # Подготовка временного имени для безопасной записи
            temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding='utf-8')  # Сохранение результата текущего архива
            temporary.replace(checkpoint)  # Атомарное обновление результата архива
            print(f"{position}/{len(selected)}: {payload['summary']['Статус']}, строк {payload['summary']['Строк_прочитано']}, сигналов {payload['summary']['Строк_с_целевыми_сигналами']}")  # Вывод прогресса обработки
            if position % 10 == 0:  # Проверка необходимости очередного сохранения итоговых CSV
                save_results()  # Промежуточное сохранение двух агрегированных таблиц
    total = save_results()  # Итоговая сборка результатов после всех архивов
    print(f'Готово: обработано {total} ZIP, файл {SUMMARY_PATH.name}')  # Вывод имени сводки по архивам
    if PATTERNS_PATH.exists():  # Проверка наличия обнаруженных типов диагностических сообщений
        print(f'Файл контекста ошибок: {PATTERNS_PATH.name}')  # Вывод имени второй таблицы
    print('Примечание: подсчитаны текстовые сигналы в ограниченных фрагментах, а не независимые технические инциденты')  # Указание ограничения полученной статистики


if __name__ == '__main__':  # Проверка самостоятельного запуска файла
    main()  # Выполнение углублённого исследования выбранных архивов
