def library():
    books = {
        "Purple Hibiscus": ("Chimamanda Adichie", 2003),
        "Percy Jackson": ("Rick Riordan", 2005),
        "Diary of a Wimpy Kid": ("Jeff Kinney", 2007)
    }

    while True:
        print("--- Library Menu ---")
        print("1. Search by title")
        print("2. Add a new book")
        print("3. List books by author")
        print("4. Exit")

        choice = input("Choose an option: ")

        if choice == "1":
            title = input("Enter book title: ")
            if title in books:
                author, year = books[title]
                print(f"{title} by {author}, {year}")
            else:
                print("Book not found.")
        elif choice == "2":
            title = input("Book title: ")
            author = input("Author: ")
            year = int(input("Year: "))
            books[title] = (author, year)
            print("Book added.")
        elif choice == "3":
            search_author = input("Enter author's name: ")
            found = False
            for title, (author, year) in books.items():
                if search_author.lower() == author.lower():
                    print(f"{title} ({year})")
                    found = True
            if not found:
                print("No books found for that author.")
        elif choice == "4":
            break
        else:
            print("Invalid option.")


library()
