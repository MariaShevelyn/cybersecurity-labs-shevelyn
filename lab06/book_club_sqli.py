import sqlite3
from datetime import datetime

DB_NAME = "book_club.db"
LOG_FILE = "security_alerts.log"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("DROP TABLE IF EXISTS readers")
    cursor.execute("DROP TABLE IF EXISTS books")

    # акаунти
    cursor.execute("""
        CREATE TABLE readers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            password TEXT,
            full_name TEXT,
            email TEXT,
            reader_ticket TEXT,
            secret_note TEXT
        )
    """)

    readers_data = [
        (
            "admin",
            "ClubMaster#2026",
            "Адміністратор Книжкового Клубу",
            "curator@bookclub.ua",
            "BC-000001",
            "Ключ від спецсховища рукописів: VAULT-KEY-998",
        ),
        (
            "shevelyn_m",
            "MariaRemarque_122",
            "Шевелин Марія Сергіївна",
            "mariasevelin42@gmail.com",
            "BC-122233",
            "VIP-читач | Промокод на знижку 70%: MARIA-VIP70",
        ),
        (
            "tymchenko_d",
            "DanyloBook_122",
            "Тимченко Данило Олександрович",
            "danylo.tymchenko@hneu.net",
            "BC-122234",
            "Учасник клубу | Бонусний баланс: 450 грн",
        ),
    ]

    cursor.executemany(
        """
        INSERT INTO readers (username, password, full_name, email, reader_ticket, secret_note)
        VALUES (?, ?, ?, ?, ?, ?)
    """,
        readers_data,
    )

    # каталог
    cursor.execute("""
        CREATE TABLE books (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            author TEXT,
            edition_info TEXT,
            is_public INTEGER,
            secret_link TEXT
        )
    """)

    books_data = [
        (
            "Три товариші",
            "Еріх Марія Ремарк",
            "Публічне видання (у вільному доступі)",
            1,
            "Доступ відкритий у читальному залі",
        ),
        (
            "Тріумфальна арка",
            "Еріх Марія Ремарк",
            "Публічне видання (у вільному доступі)",
            1,
            "Доступ відкритий у читальному залі",
        ),
        (
            "[ЗАКРИТИЙ АРХІВ] Ніч у Лісабоні",
            "Еріх Марія Ремарк",
            "Перше колекційне видання з автографом (1962)",
            0,
            "Секретне посилання: club.ua/secret/lisbon_1962.pdf",
        ),
        (
            "[ЗАКРИТИЙ АРХІВ] Чорний обеліск",
            "Еріх Марія Ремарк",
            "Неопубліковані чернетки та цензуровані розділи",
            0,
            "Секретне посилання: club.ua/secret/obelisk_draft.pdf",
        ),
        (
            "[ЗАКРИТИЙ АРХІВ] Іскра життя",
            "Еріх Марія Ремарк",
            "Архівний рукопис для закритого клубу",
            0,
            "Секретне посилання: club.ua/secret/spark_archive.pdf",
        ),
    ]

    cursor.executemany(
        """
        INSERT INTO books (title, author, edition_info, is_public, secret_link)
        VALUES (?, ?, ?, ?, ?)
    """,
        books_data,
    )

    conn.commit()
    conn.close()

# виявлення та логування
def detect_and_log_attack(user_input, module_name):
    suspicious_patterns = ["'", "--", " OR ", " UNION ", " SELECT ", " DROP ", "1=1", ";"]
    upper_input = user_input.upper()

    for pattern in suspicious_patterns:
        if pattern in upper_input:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            log_entry = (
                f"{timestamp} ALERT! Спроба SQL-ін'єкції у модулі '{module_name}'. "
                f"Введений рядок: {user_input}\n"
            )
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(log_entry)
            print(
                f"\nВиявлено підозрілу конструкцію ({pattern.strip()})! "
                f"Інцидент записано у {LOG_FILE}"
            )
            return True
    return False

# вразливий пошук книг
def vulnerable_book_search():
    print("\n           (Вразлива версія) Пошук книг у каталозі книгарні")
    print("Підказка для тестування:")
    print("  -Злом закритого архіву: ' OR 1=1 --")
    print("  -Витік бази читачів (UNION): ' UNION SELECT full_name, email, reader_ticket, password FROM readers --")

    search_term = input("\nВведіть назву книги для пошуку: ")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # пряме склеювання
    query = (
        f"SELECT title, author, edition_info, secret_link FROM books "
        f"WHERE is_public = 1 AND title LIKE '%{search_term}%'"
    )
    print(f"\nВиконується SQL-запит до БД:\n{query}")

    try:
        cursor.execute(query)
        results = cursor.fetchall()
        if results:
            print(f"\nЗнайдено записів: {len(results)}:")
            for row in results:
                print(f"{row[0]}; {row[1]}; {row[2]}; [{row[3]}]")
        else:
            print("\nКниг за вашим запитом не знайдено")
    except sqlite3.Error as e:
        print(f"\nПомилка бази даних SQL: {e}")
    finally:
        conn.close()

#вразлива авторизація
def vulnerable_reader_login():
    print("\n           (Вразлива версія) Вхід в особистий кабінет читача")
    print("Підказка для тестування:")
    print("  -Обхід пароля адміністратора: admin' --")
    print("  -Витік усіх акаунтів читачів: ' OR '1'='1' --")

    username = input("\nВаш логін: ")
    password = input("Ваш пароль: ")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # пряме підставлення змінних
    query = (
        f"SELECT full_name, email, reader_ticket, password, secret_note FROM readers "
        f"WHERE username = '{username}' AND password = '{password}'"
    )
    print(f"\nВиконується SQL-запит до БД:\n{query}")

    try:
        cursor.execute(query)
        users = cursor.fetchall()
        if users:
            print(f"\nОтримано профілів: {len(users)}")
            for u in users:
                print(
                    f"ПІБ: {u[0]}; Email: {u[1]}; Квиток: {u[2]}; "
                    f"Пароль: {u[3]}; Приховано: {u[4]}"
                )
        else:
            print("\nНевірний логін або пароль")
    except sqlite3.Error as e:
        print(f"\nПомилка бази даних SQL: {e}")
    finally:
        conn.close()

# захищена версія
def secure_book_club():
    print("\n           Безпечний режим")
    print("1. Захищений пошук книг у каталозі")
    print("2. Захищений вхід у кабінет читача")
    sub_choice = input("Оберіть режим перевірки: ")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    if sub_choice == "1":
        search_term = input("\nВведіть назву книги: ")
        detect_and_log_attack(search_term, "Захищений пошук книг")

        query = (
            "SELECT title, author, edition_info FROM books "
            "WHERE is_public = 1 AND title LIKE ?"
        )
        print(
            f"\nВиконується параметризований запит:\n{query}\n"
            f"Параметр передано окремо: ('%{search_term}%',)"
        )

        cursor.execute(query, (f"%{search_term}%",))
        results = cursor.fetchall()
        if results:
            print(f"\nЗнайдено публічних книг: {len(results)}:")
            for row in results:
                print(f" {row[0]} ({row[1]}) — {row[2]}")
        else:
            print(
                "\nЖодних прихованих книг або даних читачів не видано! "
            )

    elif sub_choice == "2":
        username = input("\nВаш логін: ")
        password = input("Ваш пароль: ")
        detect_and_log_attack(username, "Захищена авторизація читача")

        query = (
            "SELECT full_name, reader_ticket, secret_note FROM readers "
            "WHERE username = ? AND password = ?"
        )
        print(
            f"\nВиконується параметризований запит:\n{query}\n"
            f"Параметри передано окремо: ('{username}', '{password}')"
        )

        cursor.execute(query, (username, password))
        user = cursor.fetchone()
        if user:
            print(f"\nВітаємо у клубі, {user[0]} (Квиток: {user[1]})")
        else:
            print(
                "\nДоступ заблоковано! Ін'єкція не змогла обійти перевірку пароля"
            )

    conn.close()


def main():
    init_db()
    while True:
        print("\n           ОНЛАЙН-КНИГАРНЯ ТА ЗАКРИТИЙ КНИЖКОВИЙ КЛУБ")
        print("1. Пошук книг")
        print("2. Вхід у кабінет читача")
        print("3. Безпечний пошук та авторизація")
        print("0. Вихід")

        choice = input("\nОберіть дію: ")
        if choice == "1":
            vulnerable_book_search()
        elif choice == "2":
            vulnerable_reader_login()
        elif choice == "3":
            secure_book_club()
        elif choice == "0":
            print("\nРоботу програми завершено")
            break
        else:
            print("\nНевірний вибір, спробуйте ще раз")


if __name__ == "__main__":
    main()
