input_file = "users_original_copy.txt"
output_file = "hashcat_hashes.txt"

with open(input_file, "r") as source:
    with open(output_file, "w") as destination:

        for line in source:
            username, salt, password_hash = line.strip().split(":")

            destination.write(password_hash + ":" + salt + "\n")

print("Conversion completed successfully.")
