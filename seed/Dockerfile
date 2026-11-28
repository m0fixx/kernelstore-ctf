# Seeder: richtet CTFd ein und legt die Challenges an. Build-Context = Repo-Root,
# damit flags.json (CI) und die PCAP mit hineinkopiert werden können.
FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir requests
COPY seed/seeder.py seed/challenges.json ./
COPY shop/flags.json ./flags.json
COPY pcap/zahlungsverkehr.pcap ./zahlungsverkehr.pcap
CMD ["python", "seeder.py"]
