import mmh3
import math
import time
import json


class HyperLogLog:
    def __init__(self, p=5):
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        self.alpha = self._get_alpha()
        self.small_range_correction = 5 * self.m / 2  # Поріг для малих значень

    def _get_alpha(self):
        if self.p <= 16:
            return 0.673
        elif self.p == 32:
            return 0.697
        else:
            return 0.7213 / (1 + 1.079 / self.m)

    def add(self, item):
        x = mmh3.hash(str(item), signed=False)
        j = x & (self.m - 1)
        w = x >> self.p
        self.registers[j] = max(self.registers[j], self._rho(w))

    def _rho(self, w):
        return len(bin(w)) - 2 if w > 0 else 32

    def count(self):
        Z = sum(2.0**-r for r in self.registers)
        E = self.alpha * self.m * self.m / Z

        if E <= self.small_range_correction:
            V = self.registers.count(0)
            if V > 0:
                return self.m * math.log(self.m / V)

        return E


def extract_ip_from_log_line(line):
    """Витягує IP-адресу з рядка логу (JSON формат)"""
    try:
        log_entry = json.loads(line)
        return log_entry.get("remote_addr")
    except (json.JSONDecodeError, AttributeError):
        return None


def load_ips_from_log(log_file_path):
    """
    Завантажує IP-адреси з файлу логу

    Returns:
        list: список IP-адрес
    """
    ips = []
    try:
        with open(log_file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                ip = extract_ip_from_log_line(line)
                if ip:
                    ips.append(ip)
    except FileNotFoundError:
        print(f"Файл {log_file_path} не знайдено!")
    return ips


def exact_count_unique_ips(ips):
    """
    Точний підрахунок унікальних IP-адрес за допомогою set

    Args:
        ips: список IP-адрес

    Returns:
        tuple: (кількість унікальних IP, час виконання в мілісекундах)
    """
    start_time = time.time()
    unique_ips = set(ips)
    elapsed_time = (time.time() - start_time) * 1000  # Конвертуємо в мілісекунди
    return len(unique_ips), elapsed_time


def hyperloglog_count_unique_ips(ips, p=14):
    """
    Наближений підрахунок унікальних IP-адрес за допомогою HyperLogLog

    Args:
        ips: список IP-адрес
        p: точність HyperLogLog (за замовчуванням 14)

    Returns:
        tuple: (оцінка кількості унікальних IP, час виконання в мілісекундах)
    """
    start_time = time.time()
    hll = HyperLogLog(p=p)

    for ip in ips:
        hll.add(ip)

    count = hll.count()
    elapsed_time = (time.time() - start_time) * 1000  # Конвертуємо в мілісекунди
    return count, elapsed_time


def compare_methods(log_file_path):
    """
    Порівняння точного підрахунку та HyperLogLog
    """
    print("Початок аналізу...")
    print()

    # Завантаження IP-адрес з логу (не враховується в порівнянні)
    print("Завантаження IP-адрес з файлу логу...")
    ips = load_ips_from_log(log_file_path)

    if not ips:
        print("Не вдалося завантажити IP-адреси!")
        return

    print(f"Завантажено {len(ips)} записів")
    print()

    # Точний підрахунок
    print("Виконується точний підрахунок...")
    exact_count, exact_time = exact_count_unique_ips(ips)

    # HyperLogLog підрахунок
    print("Виконується HyperLogLog підрахунок...")
    hll_count, hll_time = hyperloglog_count_unique_ips(ips)

    # Виведення результатів
    print()
    print("Результати порівняння:")
    print(f"{'':30} Точний підрахунок   HyperLogLog")
    print(f"Унікальні елементи      {exact_count:20.1f}   {hll_count:10.1f}")
    print(f"Час виконання (мс)      {exact_time:20.2f}   {hll_time:10.2f}")

    # Додаткова статистика
    if exact_count > 0:
        error_rate = abs(exact_count - hll_count) / exact_count * 100
        print()
        print(f"Похибка HyperLogLog: {error_rate:.2f}%")
        if exact_time > 0 and hll_time > 0:
            speedup = exact_time / hll_time
            print(f"Прискорення: {speedup:.2f}x")


if __name__ == "__main__":
    log_file_path = "lms-stage-access.log"
    compare_methods(log_file_path)
