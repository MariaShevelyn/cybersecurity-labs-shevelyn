import base64
import hashlib
import json
import os
import re
from pathlib import Path
from PIL import Image, ImageChops

END_MARKER = "###END###"
MOD = 1000007
MULTIPLIER = 7
MAGIC = b"LR7_OK::"

DEFAULT_COVER = "cover.png"
DEFAULT_STEGO = "protected_photo.png"
TEMP_PACKAGE = "temp_signed_package.json"
TEMP_VERIFY_DOC = "temp_verify_doc.tmp"
TEMP_JPG = "temp_compressed_test.jpg"

# аналізатор паролів
def parse_birth_date(birth_date):
    digits = re.sub(r"\D", "", birth_date)
    if len(digits) == 8:
        return digits[:2], digits[2:4], digits[4:]
    return None, None, None

def analyze_password(password, name, birth_date, surname=""):
    score = 0
    problems = []
    recommendations = []

    name_lower = name.strip().lower()
    surname_lower = surname.strip().lower()
    password_lower = password.lower()

    if name_lower and name_lower in password_lower:
        problems.append("Пароль містить ім'я користувача")
        recommendations.append("Не використовуйте ім'я у паролі")
    else:
        score += 1

    day, month, year = parse_birth_date(birth_date)
    if day and month and year:
        if year in password:
            problems.append("Пароль містить рік народження")
            recommendations.append("Не використовуйте рік народження у паролі")
        else:
            score += 1

        if day in password:
            problems.append("Пароль містить день народження")
            recommendations.append("Не використовуйте день народження у паролі")
        else:
            score += 1

        if month in password:
            problems.append("Пароль містить місяць народження")
            recommendations.append("Не використовуйте місяць народження у паролі")
        else:
            score += 1

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
        problems.append("Пароль має середню довжину")
        recommendations.append("Бажано використовувати пароль довжиною не менше 12 символів")
    else:
        problems.append("Пароль занадто короткий")
        recommendations.append("Збільшіть довжину пароля щонайменше до 12 символів")

    has_lowercase = bool(re.search(r"[a-zа-яіїєґ]", password))
    has_uppercase = bool(re.search(r"[A-ZА-ЯІЇЄҐ]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^a-zA-Zа-яА-ЯіїєґІЇЄҐ0-9]", password))

    if has_lowercase:
        score += 1
    else:
        problems.append("Відсутні маленькі літери")
        recommendations.append("Додайте маленькі літери")

    if has_uppercase:
        score += 1
    else:
        problems.append("Відсутні великі літери")
        recommendations.append("Додайте великі літери")

    if has_digit:
        score += 1
    else:
        problems.append("Відсутні цифри")
        recommendations.append("Додайте цифри")

    if has_special:
        score += 1
    else:
        problems.append("Відсутні спеціальні символи")
        recommendations.append("Додайте спеціальні символи")

    common_words = [
        "password", "qwerty", "admin", "welcome",
        "password123", "qwerty123", "admin123",
    ]
    found_word = next((w for w in common_words if w in password_lower), None)
    if found_word:
        problems.append(f"Пароль містить поширене слово: {found_word}")
        recommendations.append("Не використовуйте поширені слова")
    else:
        score += 1

    if surname_lower and surname_lower in password_lower:
        problems.append("Пароль містить прізвище користувача")
        recommendations.append("Не використовуйте прізвище у паролі")
        score -= 2

    score = max(0, min(10, score))

    if score <= 3:
        level = "Низький"
    elif score <= 6:
        level = "Середній"
    elif score <= 8:
        level = "Хороший"
    else:
        level = "Високий"

    return score, level, problems, list(dict.fromkeys(recommendations))

def ask_strong_password(prompt_text, name, birth_date, surname):
    while True:
        pwd = input(prompt_text).strip()
        if not pwd:
            print(" Пароль не може бути порожнім!")
            continue

        score, level, problems, recommendations = analyze_password(
            pwd, name, birth_date, surname
        )
        print(f"  [Аналіз пароля] {'*' * len(pwd)} | Оцінка: {score}/10 ({level})")
        for p in problems:
            print(f"    ! {p}")
        for r in recommendations:
            print(f"    + {r}")

        if score < 8:
            retry = input(" Пароль слабкий (<8/10). Ввести інший? (т/н, Enter = т): ").strip().lower()
            if retry in ("", "т", "так", "y", "yes"):
                continue
        return pwd

# цифровий підпис
def compute_hash(data_bytes, algorithm="sha256"):
    if algorithm == "sha512":
        return hashlib.sha512(data_bytes).hexdigest()
    elif algorithm == "blake2b":
        return hashlib.blake2b(data_bytes).hexdigest()
    return hashlib.sha256(data_bytes).hexdigest()

def generate_key_pair(surname, birth_date, secret_word, algorithm="sha256"):
    personal_string = f"{surname}{birth_date}{secret_word}"
    raw_hash = compute_hash(personal_string.encode("utf-8"), algorithm)

    private_key = int(raw_hash[:12], 16) % MOD
    public_key = (private_key * MULTIPLIER) % MOD

    return raw_hash, private_key, public_key

def get_document_hash(file_path, algorithm="sha256"):
    content = Path(file_path).read_bytes()
    hex_hash = compute_hash(content, algorithm)
    numeric_hash = int(hex_hash[:12], 16)
    return hex_hash, numeric_hash

def create_signature(file_path, private_key, algorithm="sha256"):
    _, doc_hash = get_document_hash(file_path, algorithm)
    signature = doc_hash ^ private_key
    return signature

def verify_signature(file_path, signature, public_key, algorithm="sha256"):
    _, current_doc_hash = get_document_hash(file_path, algorithm)

    inverse_multiplier = pow(MULTIPLIER, -1, MOD)
    recovered_key = (public_key * inverse_multiplier) % MOD

    decrypted_signature = signature ^ recovered_key

    is_valid = (decrypted_signature == current_doc_hash)
    status = "Підпис ДІЙСНИЙ" if is_valid else "Підпис ПІДРОБЛЕНИЙ"

    return is_valid, status, decrypted_signature, current_doc_hash

def prepare_demo_document(file_path, surname):
    content = (
        f"Власник документа: {surname}\n"
        f"Спеціальність: 122 Комп'ютерні науки\n"
        f"Навички: Python, SQL, C++, C#\n"
    )
    Path(file_path).write_text(content, encoding="utf-8")

# стенографія
def text_to_bits(text):
    data = text.encode("utf-8")
    return "".join(f"{byte:08b}" for byte in data)

def bits_to_text(bits):
    bits = bits[:len(bits) // 8 * 8]
    data = bytes(
        int(bits[i:i + 8], 2)
        for i in range(0, len(bits), 8)
    )
    return data.decode("utf-8", errors="replace")

def hide_message(input_image, output_image, message):
    with Image.open(input_image) as source:
        image = source.convert("RGB")

    data = (message + END_MARKER).encode("utf-8")

    header = f"{len(data):032b}"
    payload = text_to_bits(message + END_MARKER)
    all_bits = header + payload

    capacity = image.width * image.height * 3

    if len(all_bits) > capacity:
        raise ValueError("Повідомлення завелике для цього зображення")

    pixels = list(image.getdata())
    new_pixels = []
    bit_index = 0

    for pixel in pixels:
        rgb = list(pixel)

        for channel in range(3):
            if bit_index < len(all_bits):
                bit = int(all_bits[bit_index])
                rgb[channel] = (rgb[channel] & 254) | bit
                bit_index += 1

        new_pixels.append(tuple(rgb))

    result = Image.new("RGB", image.size)
    result.putdata(new_pixels)
    result.save(output_image, format="PNG")

    return len(all_bits)

def extract_message(encoded_image):
    with Image.open(encoded_image) as source:
        image = source.convert("RGB")

    pixels = list(image.getdata())
    bits = []

    for pixel in pixels:
        for channel_value in pixel:
            bits.append(str(channel_value & 1))

    if len(bits) < 32:
        raise ValueError("Зображення замале")

    message_length = int("".join(bits[:32]), 2)
    required_length = 32 + message_length * 8

    if required_length > len(bits):
        raise ValueError(
            "Некоректна довжина даних. "
            "Можливо, зображення не містить повідомлення"
        )

    message_bits = "".join(bits[32:required_length])
    message_bytes = bytes(
        int(message_bits[i:i + 8], 2)
        for i in range(0, len(message_bits), 8)
    )

    decoded = message_bytes.decode("utf-8", errors="replace")

    if not decoded.endswith(END_MARKER):
        raise ValueError(
            "Маркер кінця не знайдено. "
            "Можливо, зображення пошкоджене"
        )

    return decoded[:-len(END_MARKER)]


def analyze_images(original_path, encoded_path):
    with Image.open(original_path) as source:
        original = source.convert("RGB")

    with Image.open(encoded_path) as source:
        encoded = source.convert("RGB")

    if original.size != encoded.size:
        raise ValueError("Розміри зображень не збігаються")

    difference = ImageChops.difference(original, encoded)
    diff_pixels = list(difference.getdata())

    total_pixels = original.width * original.height

    changed_pixels = sum(1 for pixel in diff_pixels if pixel != (0, 0, 0))
    changed_channels = sum(1 for pixel in diff_pixels for value in pixel if value != 0)
    max_difference = max((max(pixel) for pixel in diff_pixels), default=0)

    original_size = os.path.getsize(original_path)
    encoded_size = os.path.getsize(encoded_path)

    changed_percent = (changed_pixels / total_pixels * 100) if total_pixels else 0

    print("\n" + "-" * 45)
    print("         Аналіз змін у зображенні")
    print(f"Роздільна здатність: {original.width} × {original.height}")
    print(f"Загальна кількість пікселів: {total_pixels}")
    print(f"Змінених пікселів: {changed_pixels} ({changed_percent:.4f}%)")
    print(f"Змінених кольорових каналів: {changed_channels}")
    print(f"Максимальна різниця значення каналу: {max_difference}")
    print(f"Розмір оригіналу: {original_size} байт")
    print(f"Розмір нового PNG: {encoded_size} байт")
    print(f"Різниця розмірів файлів: {encoded_size - original_size:+} байт")

# маскування
def xor_with_keystream(data, password, salt):
    key_material = hashlib.sha256(salt + password.encode("utf-8")).digest()
    out = bytearray(len(data))
    block = b""
    counter = 0

    for i, byte in enumerate(data):
        if i % 32 == 0:
            block = hashlib.sha256(key_material + counter.to_bytes(4, "big")).digest()
            counter += 1
        out[i] = byte ^ block[i % 32]

    return bytes(out)

def pack_payload(json_text, stego_password):
    salt = os.urandom(16)
    masked = xor_with_keystream(MAGIC + json_text.encode("utf-8"), stego_password, salt)
    return base64.b64encode(salt + masked).decode("ascii")

def unpack_payload(b64_text, stego_password):
    raw = base64.b64decode(b64_text.encode("ascii"))
    if len(raw) < 16 + len(MAGIC):
        raise ValueError("Пошкоджена структура прихованих даних")

    salt = raw[:16]
    masked = raw[16:]
    plain = xor_with_keystream(masked, stego_password, salt)

    if not plain.startswith(MAGIC):
        raise PermissionError(
            "Невірний пароль від PNG-контейнера! Доступ до прихованого файлу заблоковано"
        )

    return plain[len(MAGIC):].decode("utf-8")

def secure_delete_file(file_path):
    path = Path(file_path)
    if not path.exists():
        return
    file_size = path.stat().st_size
    with open(path, "wb") as f:
        if file_size > 0:
            f.write(os.urandom(file_size))
        f.flush()
        os.fsync(f.fileno())
    path.unlink()

def ensure_default_cover(path):
    if path == DEFAULT_COVER and not Path(path).is_file():
        w, h = 400, 300
        img = Image.new("RGB", (w, h))
        pixels = img.load()
        for y in range(h):
            for x in range(w):
                pixels[x, y] = (
                    70 + int(80 * x / w),
                    40 + int(70 * y / h),
                    130 + int(90 * (x + y) / (w + h)),
                )
        img.save(path, format="PNG")
        print(f"  Створено тестову картинку '{path}' ({w}×{h})")

def normalize_png_output(path):
    p = Path(path)
    if p.suffix.lower() != ".png":
        new_path = str(p.with_suffix(".png"))
        print(f"  Формат змінено на PNG: '{new_path}'")
        return new_path
    return path

# режими
def protect_file_flow():
    print("\n" + "-" * 58)
    print("             Режим 1. Двоетапний захист особистого файлу")

    surname = input("Введіть прізвище: ").strip()
    name = input("Введіть ім'я: ").strip()
    birth_date = input("Введіть дату народження: ").strip()

    print("\nДоступні алгоритми хешування: 1 - SHA-256, 2 - SHA-512, 3 - BLAKE2b")
    algo_choice = input("Оберіть алгоритм: ").strip()
    algo_map = {"1": "sha256", "2": "sha512", "3": "blake2b"}
    algorithm = algo_map.get(algo_choice, "sha256")

    default_doc = f"резюме_{surname}.txt"
    doc_path = input(f"Файл для захисту: ").strip().strip('"')
    if not Path(doc_path).is_file():
        if doc_path == default_doc:
            prepare_demo_document(doc_path, surname)
            print(f"Створено тестовий документ '{doc_path}'")
        else:
            print(f"Помилка! Файл '{doc_path}' не знайдено")
            return

    cover_path = input(f"Введіть шлях до базового зображення: ").strip().strip('"')
    ensure_default_cover(cover_path)
    if not Path(cover_path).is_file():
        print(f"Помилка! Зображення '{cover_path}' не знайдено")
        return

    output_path = input(f"Куди зберегти результат: ").strip().strip('"')
    output_path = normalize_png_output(output_path)

    print("\n           Перевірка паролів")
    secret_word = ask_strong_password(
        "Секретне слово РІВНЯ 1: ", name, birth_date, surname
    )
    stego_password = ask_strong_password(
        "Пароль РІВНЯ 2: ", name, birth_date, surname
    )

    print("\n           Створення цифрового підпису")
    raw_key_hash, private_key, public_key = generate_key_pair(
        surname, birth_date, secret_word, algorithm
    )
    doc_hex_hash, doc_num_hash = get_document_hash(doc_path, algorithm)
    signature = create_signature(doc_path, private_key, algorithm)

    content_bytes = Path(doc_path).read_bytes()
    package = {
        "filename": Path(doc_path).name,
        "content_b64": base64.b64encode(content_bytes).decode("ascii"),
        "signature": signature,
        "public_key": public_key,
        "algorithm": algorithm,
    }

    Path(TEMP_PACKAGE).write_text(
        json.dumps(package, ensure_ascii=False), encoding="utf-8"
    )

    print(f"Алгоритм хешування:      {algorithm.upper()}")
    print(f"Хеш персональних даних:  {raw_key_hash[:32]}")
    print(f"Приватний ключ:          {private_key}")
    print(f"Публічний ключ:          {public_key}")
    print(f"Хеш документа:           {doc_hex_hash[:32]}")
    print(f"Числове значення хешу:   {doc_num_hash}")
    print(f"Цифровий підпис:         {signature}")
    print(f"Тимчасовий пакет:        {TEMP_PACKAGE}")

    print("\n           Маскування паролем та LSB у PNG")
    try:
        json_text = Path(TEMP_PACKAGE).read_text(encoding="utf-8")
        stego_message = pack_payload(json_text, stego_password)

        first_char = stego_message[0]
        print(f"Перший символ пакета: {first_char!r}")
        print(
            "Його двійковий код: "
            + " ".join(f"{b:08b}" for b in first_char.encode("utf-8"))
        )

        bits_written = hide_message(cover_path, output_path, stego_message)
        print(f"Повідомлення успішно приховано у '{output_path}'")
        print(f"Записано бітів разом із заголовком і маркером: {bits_written}")
    except (OSError, ValueError) as error:
        print(f"\nПомилка: {error}")
        return
    finally:
        if Path(TEMP_PACKAGE).exists():
            secure_delete_file(TEMP_PACKAGE)
            print(f"Тимчасовий файл '{TEMP_PACKAGE}' перезаписано та видалено!")

    analyze_images(cover_path, output_path)
    print("\nОсобистий файл захищено у два етапи")

def restore_file_flow():
    print("\n" + "-" * 58)
    print("             Режим 2. Відновлення та перевірка файлу з PNG")

    stego_path = input(f"Захищений PNG-файл: ").strip().strip('"')
    if not Path(stego_path).is_file():
        print(f"Помилка! Файл '{stego_path}' не знайдено")
        return

    stego_password = input("Введіть пароль РІВНЯ 2: ").strip()
    try:
        extracted_b64 = extract_message(stego_path)
        json_text = unpack_payload(extracted_b64, stego_password)
        package = json.loads(json_text)
    except (PermissionError, ValueError, OSError, json.JSONDecodeError) as error:
        print(f"\nДоступ заблоковано {error}")
        return

    print(f"\nПакет успішно витягнуто! Всередині файл: '{package['filename']}'")
    print(f"Використаний алгоритм хешування: {package['algorithm'].upper()}")

    surname = input("Прізвище власника: ").strip()
    birth_date = input("Дата народження власника: ").strip()
    secret_word = input("Введіть секретне слово РІВНЯ 1: ").strip()

    content_bytes = base64.b64decode(package["content_b64"])
    algorithm = package["algorithm"]
    _, _, derived_public_key = generate_key_pair(surname, birth_date, secret_word, algorithm)

    try:
        Path(TEMP_VERIFY_DOC).write_bytes(content_bytes)
        is_valid, status, dec_sig, curr_hash = verify_signature(
            TEMP_VERIFY_DOC, package["signature"], derived_public_key, algorithm
        )
    finally:
        secure_delete_file(TEMP_VERIFY_DOC)

    key_matches = (derived_public_key == package["public_key"])
    print("\n           Результат перевірки цифрового підпису")
    print(f"Збіг публічного ключа:   {key_matches}")
    print(f"Розшифрований підпис:    {dec_sig}")
    print(f"Хеш поточного документа: {curr_hash}")
    print(f"Результат: {status}")

    if not (is_valid and key_matches):
        print("\nНевірне секретне слово або документ змінено!")
        return

    safe_name = Path(package["filename"]).name or "document.txt"
    restored_path = f"restored_{safe_name}"
    Path(restored_path).write_bytes(content_bytes)

    print(f"\nОригінальний файл відновлено: '{restored_path}'")
    try:
        print("\nВміст відновленого файлу")
        print(content_bytes.decode("utf-8").strip())
    except UnicodeDecodeError:
        print("(Файл містить двійкові дані)")

def security_tests_flow():
    print("\n" + "-" * 58)
    print("             Режим 3. Демонстрація спроб обходу та атак")

    stego_path = input(f"Захищений PNG-файл: ").strip().strip('"')
    if not Path(stego_path).is_file():
        print(f"Помилка! Файл '{stego_path}' не знайдено. Спочатку запустіть Режим 1.")
        return

    surname = input("Прізвище власника: ").strip()
    birth_date = input("Дата народження власника: ").strip()
    right_secret = input("Справжнє секретне слово РІВНЯ 1: ").strip()
    right_stego = input("Справжній пароль РІВНЯ 2: ").strip()

    try:
        extracted_b64 = extract_message(stego_path)
    except (ValueError, OSError) as error:
        print(f"Помилка читання PNG: {error}")
        return

    print("\nТест 1. Невірний пароль до PNG-контейнера:")
    try:
        unpack_payload(extracted_b64, "WrongPass999!")
        print("ПОМИЛКА: захист обійдено!")
    except PermissionError as error:
        print(f"Захист спрацював {error}")

    try:
        json_text = unpack_payload(extracted_b64, right_stego)
        package = json.loads(json_text)
    except (PermissionError, ValueError, json.JSONDecodeError) as error:
        print(f"\nПомилка: не вдалося розпакувати пакет справжнім паролем рівня 2 ({error})")
        return

    algorithm = package["algorithm"]
    _, real_private_key, real_public_key = generate_key_pair(
        surname, birth_date, right_secret, algorithm
    )
    if real_public_key != package["public_key"]:
        print("\nПомилка: введено невірне справжнє секретне слово рівня 1 або дані власника!")
        return

    original_bytes = base64.b64decode(package["content_b64"])

    try:
        Path(TEMP_VERIFY_DOC).write_bytes(original_bytes)

        print("\nТест 2. Пароль PNG відомий, але введено чуже секретне слово:")
        _, _, fake_pub = generate_key_pair(surname, birth_date, "FakeKey123!", algorithm)
        is_valid, status, dec_sig, curr_hash = verify_signature(
            TEMP_VERIFY_DOC, package["signature"], fake_pub, algorithm
        )
        print(f"Розшифрований підпис: {dec_sig} | Хеш документа: {curr_hash}")
        print(f"Захист спрацював {status} (невірне секретне слово!)" if not is_valid else "ПОМИЛКА!")

        print("\nТест 3. Спроба модифікації підписаного документа:")
        Path(TEMP_VERIFY_DOC).write_bytes(original_bytes + b"\nDodatkovi falshyvni dani")
        is_valid, mod_status, mod_dec, mod_hash = verify_signature(
            TEMP_VERIFY_DOC, package["signature"], real_public_key, algorithm
        )
        print(f"Розшифрований підпис: {mod_dec} | Хеш зміненого файлу: {mod_hash}")
        print(f"Захист спрацював {mod_status} (виявлено зміну вмісту документа!)" if not is_valid else "ПОМИЛКА!")

        Path(TEMP_VERIFY_DOC).write_bytes(original_bytes)

        print("\nТест 4. Спроба підробки підпису без знання приватного ключа:")
        fake_private_key = (real_private_key + 12345) % MOD
        fake_signature = create_signature(TEMP_VERIFY_DOC, fake_private_key, algorithm)
        is_valid, fake_status, fake_dec, orig_hash = verify_signature(
            TEMP_VERIFY_DOC, fake_signature, real_public_key, algorithm
        )
        print(f"Фальшивий підпис: {fake_signature} | Розшифровано: {fake_dec} | Очікувано: {orig_hash}")
        print(f"Захист спрацював {fake_status} (ключ підпису не відповідає публічному ключу!)" if not is_valid else "ПОМИЛКА!")
    finally:
        secure_delete_file(TEMP_VERIFY_DOC)

    print("\nТест 5. Імітація пересилання через месенджер:")
    try:
        with Image.open(stego_path) as img:
            img.convert("RGB").save(TEMP_JPG, format="JPEG", quality=85)
        extract_message(TEMP_JPG)
        print("ПОМИЛКА: дані несподівано збереглися!")
    except ValueError as error:
        print(f"Очікуваний результат {error}")
    finally:
        secure_delete_file(TEMP_JPG)

def main():
    while True:
        print("\n           Система двоетапного захисту файлів")
        print("-" * 58)
        print("1. Захистити файл")
        print("2. Відновити та перевірити файл із PNG")
        print("3. Демонстрація спроб обходу та атак")
        print("0. Вихід")

        choice = input("\nОберіть дію: ").strip()
        if choice == "1":
            protect_file_flow()
        elif choice == "2":
            restore_file_flow()
        elif choice == "3":
            security_tests_flow()
        elif choice == "0":
            print("\nРоботу програми завершено")
            break
        else:
            print("Невірний вибір, спробуйте ще раз")

if __name__ == "__main__":
    main()
