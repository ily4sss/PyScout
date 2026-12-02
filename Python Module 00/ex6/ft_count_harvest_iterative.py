def  ft_count_harvest_iterative():
    days :int = int(input("Days until harvest: "))
    count :int = 1
    for count in range(1, days + 1) :
        print(f"Day {count}")
    print("Harvest time!")