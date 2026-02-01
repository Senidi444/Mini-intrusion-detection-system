#Mini IDs to detect repeated failed login attempts from IP addresses

failed_attempts= {}
last_failed_time= {}
THRESHOLD= 3

alerts= []

#open log file
with open("logs.txt","r")as file:
    for line in file:
        parts= line.strip().split('|')
        timestamp= parts[0].strip()
        ip= parts[1].strip().split(': ')[1]
        status= parts[2].strip().split()[1]

        #track failed attempts
        if status =="FAILED":
            failed_attempts[ip]= failed_attempts.get(ip, 0)+1
            last_failed_time[ip] = timestamp

            if failed_attempts[ip] > THRESHOLD:
                alert_msg = f" ⚠️ ALERT!! SUSPICIOUS ACTIVITY DETECTED FROM IP: {ip} at {timestamp}"
                print(alert_msg)
                alerts.append(alert_msg)



#print summary
print("\n==== Login Summary ====" )
for ip in failed_attempts:
    print(f"IP {ip} - {failed_attempts[ip]} failed attempts", end='')
    if failed_attempts[ip] > THRESHOLD:
        print("⚠️ ALERT!!")
    else:
        print("✅")
        

#writing alerts to a file
if alerts:
    with open("alerts.txt", "w", encoding="utf-8") as alert_file:
        for alert in alerts:
            alert_file.write(alert + "\n")
