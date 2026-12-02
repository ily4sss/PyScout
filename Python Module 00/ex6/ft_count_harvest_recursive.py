def ft_count_harvest_recursive():
    days :int = int(input("Days until harvest: "))

    def print_days(count :int):
        if count > days:
            print("Harvest time!")
            return
        print(f"Day {count}")
        print_days(count + 1)
    print_days(1)
    