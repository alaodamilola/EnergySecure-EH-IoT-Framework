#!/usr/bin/env python
# coding: utf-8

# In[ ]:


# ==============================================================================
# Curated IoT Simulation Code: Control vs. Optimized Secure Deployment Comparison
# ==============================================================================

# Import necessary libraries
import pandas as pd
import numpy as np
import simpy
import random
import os
from collections import defaultdict
from textwrap import dedent

# ========== CONFIGURATION & SETUP ==========
# --- Control Flags ---
DEBUG_PRINT = False

# --- Directory Setup ---
output_dir = 'simulation_output'
os.makedirs(output_dir, exist_ok=True)

# --- Clear previous output files ---
master_summary_filepath = os.path.join(output_dir, "master_simulation_summary_optimized.csv")
if os.path.exists(master_summary_filepath):
    os.remove(master_summary_filepath)
    print(f"Cleared previous master summary file: {master_summary_filepath}")

# Clear individual event log files
for root, dirs, files in os.walk(output_dir):
    for file in files:
        if file.startswith("event_log_") and file.endswith(".csv"):
            os.remove(os.path.join(root, file))

# --- Simulation Parameters ---
SIMULATION_DURATION = 1440
NUM_REQUESTS = 500 # Total requests to be generated in the simulation

REQUEST_INTERVAL = (3, 2) # Increased load scenario
HARVEST_RATE = 1.5

# --- Base Attack & Cost Configuration ---
BASE_ATTACK_CONFIG = {
    'jamming': {'duration': 60, 'extra_retries': 4},
    'spoofing': {'duration': 30},
    'flooding': {'duration': 30, 'flood_freq': 15},
    'stealth': {'duration': 40, 'extra_cost': 10}
}
SECURITY_COST_MAP = {'Low': 2, 'Medium': 4, 'High': 6}
THROUGHPUT_TX_COST_MAP = {10: 5, 20: 7, 50: 9}
THROUGHPUT_RX_COST_MAP = {10: 3, 20: 4, 50: 5}
MAX_LEGIT_COST = max(THROUGHPUT_TX_COST_MAP.values()) + max(THROUGHPUT_RX_COST_MAP.values()) + max(SECURITY_COST_MAP.values())
ANOMALY_ENERGY_THRESHOLD = MAX_LEGIT_COST * 1.25 # Original threshold

# --- Optimized Secure Mode Parameters ---
OPTIMIZED_ANOMALY_ENERGY_THRESHOLD = ANOMALY_ENERGY_THRESHOLD * 0.9 
ANOMALY_COST_FACTOR = 1.1 
OPTIMIZED_STRIKE_LIMIT = 3 

# --- Define possible request throughputs and security levels ---
POSSIBLE_THROUGHPUTS = list(THROUGHPUT_TX_COST_MAP.keys()) 
POSSIBLE_SECURITY_LEVELS = list(SECURITY_COST_MAP.keys())

# ========== HELPER FUNCTIONS ==========
def generate_device_profiles(device_count):
    """Generates only the device profiles."""
    return pd.DataFrame({
        'DeviceID': list(range(device_count)),
        'SensorType': np.random.choice(['Temp', 'Humidity', 'Light', 'Voltage'], device_count),
        'EnergyCap_mJ': np.round(np.random.uniform(80, 120, device_count), 1)
    })

def generate_random_attack_schedule(base_config, total_duration):
    """Generates a random, non-overlapping attack schedule."""
    from copy import deepcopy
    new_config = deepcopy(base_config)
    attack_names = list(new_config.keys())
    random.shuffle(attack_names) 
    available_slots = []
    total_attack_time = sum(config['duration'] for config in new_config.values())
    
    if total_attack_time > total_duration * 0.75:
        raise ValueError("Total attack duration is too long for the simulation time.")

    possible_starts = list(range(10, total_duration - 100))

    for attack_name in attack_names:
        duration = new_config[attack_name]['duration']
        while True:
            start_time = random.choice(possible_starts)
            end_time = start_time + duration
            is_overlapping = any(max(start_time, s) < min(end_time, e) for s, e in available_slots)
            if not is_overlapping:
                new_config[attack_name]['start'] = start_time
                available_slots.append((start_time, end_time))
                break 

    return new_config

def export_full_event_log(events_df, mode, u_count, d_count, a_ratio, e_thresh):
    """Exports the full event log to a CSV file."""
    filename = f"event_log_{mode}_U{u_count}_D{d_count}_A{a_ratio}_T{e_thresh}.csv"
    filepath = os.path.join(output_dir, filename)
    events_df.to_csv(filepath, index=False)


# ========== BASE DEVICE CLASS ==========
class BaseDevice:
    def __init__(self, env, profile, harvest_rate):
        self.env = env
        self.device_id = profile['DeviceID']
        self.sensor_type = profile['SensorType']
        self.energy = profile['EnergyCap_mJ'] 
        self.max_energy = profile['EnergyCap_mJ'] * 1.5 
        self.harvest_rate = harvest_rate 
        self.jammed = False 
        self.total_energy_harvested = 0 
        self.total_energy_used = 0 
        self.energy_depleted_count = 0 

        self.resource = simpy.Resource(env, capacity=1)
        self.resource_busy_time = 0 

        self.request_arrival_times = {}
        self.request_completion_times = {}

        self.env.process(self.harvest())

    def harvest(self):
        """Simulates continuous energy harvesting."""
        while True:
            yield self.env.timeout(1)  
            harvest_amount = self.harvest_rate
            self.energy = min(self.max_energy, self.energy + harvest_amount)
            self.total_energy_harvested += harvest_amount

# ========== SIMULATION FUNCTIONS ==========

def run_control_simulation(env, df_devices, legitimate_user_set, malicious_user_set, energy_threshold, harvest_rate, attack_config, attack_ratio, request_interval):
    """Runs a simulation in Control (unsecured) mode."""
    event_log = []
    stats = defaultdict(int)
    request_latencies = {} 

    class ControlDevice(BaseDevice):
        def process_request_process(self, req):
            request_id = req['RequestID']
            self.request_arrival_times[request_id] = self.env.now

            is_malicious = req['UserID'] in malicious_user_set
            sensor_type = req['SensorType']

            tx_cost = THROUGHPUT_TX_COST_MAP.get(req.get('ThroughputBytes', 50), 9) 
            rx_cost = THROUGHPUT_RX_COST_MAP.get(req.get('ThroughputBytes', 50), 5) 
            crypto_cost = SECURITY_COST_MAP.get(req.get('SecurityLevel', 'High'), 6) 
            base_cost = tx_cost + rx_cost + crypto_cost

            additional_attack_cost = 0
            status = 'OK' 

            if is_malicious:
                current_time = env.now
                is_jamming = (attack_config['jamming']['start'] <= current_time < attack_config['jamming']['start'] + attack_config['jamming']['duration'])
                is_stealth = (attack_config['stealth']['start'] <= current_time < attack_config['stealth']['start'] + attack_config['stealth']['duration'])
                is_spoofing = (attack_config['spoofing']['start'] <= current_time < attack_config['spoofing']['start'] + attack_config['spoofing']['duration']) 

                if is_jamming:
                    additional_attack_cost += attack_config['jamming']['extra_retries']
                    if not is_malicious: 
                        stats['jamming_influence_on_legit'] += 1 

                if is_stealth:
                     additional_attack_cost += attack_config['stealth']['extra_cost']

                if is_jamming:
                     status = 'ATTACK_ACTIVE_JAMMING'
                     stats['jamming_attacks_processed'] += 1 
                elif is_stealth:
                     status = 'ATTACK_ACTIVE_STEALTH'
                     stats['stealth_attacks_processed'] += 1 
                elif is_spoofing:
                     status = 'ATTACK_ACTIVE_SPOOFING'
                     stats['spoofing_attacks_processed'] += 1 
                else:
                     status = 'MALICIOUS_REQUEST' 

            total_cost = base_cost + additional_attack_cost

            energy_before = self.energy
            if self.energy >= total_cost: 
                self.energy -= total_cost
                self.total_energy_used += total_cost
                
                if is_malicious and not status.startswith('ATTACK_ACTIVE'): 
                     status = 'ATTACK_SUCCESS_PROCESSED' 
                     stats['illegit_requests_serviced'] += 1
                elif not is_malicious:
                    status = 'OK' 
                    stats['legit_requests_fulfilled'] += 1

                event_log.append((env.now, self.device_id, status, energy_before, self.energy, total_cost, sensor_type, request_id, req.get('ThroughputBytes'), req.get('SecurityLevel')))
                self.request_completion_times[request_id] = self.env.now

            else:
                event_log.append((env.now, self.device_id, 'DENIED', energy_before, self.energy, 0, sensor_type, request_id, req.get('ThroughputBytes'), req.get('SecurityLevel')))
                self.energy_depleted_count += 1 
                if not is_malicious:
                    stats['legit_denials'] += 1

            yield self.env.timeout(1) 
            if request_id in self.request_completion_times: 
                 self.resource_busy_time += (self.request_completion_times[request_id] - self.request_arrival_times[request_id])


    class ControlMiddleware:
        def __init__(self, env, devices, legit_users, malicious_users, attack_ratio, request_interval):
            self.env = env
            self.devices = devices
            self.device_map = defaultdict(list)
            for dev in devices:
                self.device_map[dev.sensor_type].append(dev)
            self.request_interval = request_interval
            self.malicious_users = malicious_users
            self.request_counter = 0 

            self.env.process(self.request_generator(legit_users, is_malicious=False, attack_ratio=attack_ratio))
            if malicious_users:
                 self.env.process(self.request_generator(malicious_users, is_malicious=True, attack_ratio=attack_ratio))
                 self.env.process(self.jammer())


        def request_generator(self, user_set, is_malicious, attack_ratio):
            num_reqs = NUM_REQUESTS * (1 - attack_ratio) if not is_malicious else NUM_REQUESTS * attack_ratio
            num_reqs = int(num_reqs)

            for i in range(num_reqs):
                yield self.env.timeout(random.uniform(*self.request_interval))
                self.request_counter += 1
                request_id = f"req_{self.request_counter}"
                user_id = random.choice(list(user_set))
                sensor_type = random.choice(['Temp', 'Humidity', 'Light', 'Voltage'])

                req = {
                    'RequestID': request_id,
                    'UserID': user_id,
                    'SensorType': sensor_type,
                    'ThroughputBytes': 50, 
                    'SecurityLevel': 'High' 
                }

                if is_malicious:
                     stats['attack_requests_received'] += 1
                else:
                     stats['legit_requests_received'] += 1

                self.env.process(self.handle_request(req))


        def handle_request(self, req):
            matching_devices = self.device_map.get(req['SensorType'])
            if matching_devices:
                dev = random.choice(matching_devices)
                with dev.resource.request() as device_req:
                    yield device_req 
                    self.env.process(dev.process_request_process(req)) 


        def jammer(self):
            yield env.timeout(attack_config['jamming']['start'])
            for d in self.devices:
                d.jammed = True
            yield env.timeout(attack_config['jamming']['duration'])
            for d in self.devices:
                d.jammed = False


    devices = [ControlDevice(env, row, harvest_rate) for _, row in df_devices.iterrows()]
    middleware = ControlMiddleware(env, devices, legitimate_user_set, malicious_user_set, attack_ratio, request_interval)
    env.run(until=SIMULATION_DURATION)

    stats['total_energy_harvested'] = sum(d.total_energy_harvested for d in devices)
    stats['total_energy_used'] = sum(d.total_energy_used for d in devices)
    stats['total_energy_depleted_count'] = sum(d.energy_depleted_count for d in devices)
    stats['total_resource_busy_time'] = sum(d.resource_busy_time for d in devices)

    all_latencies = []
    for dev in devices:
        for req_id in dev.request_completion_times:
            if req_id in dev.request_arrival_times:
                all_latencies.append(dev.request_completion_times[req_id] - dev.request_arrival_times[req_id])
    stats['average_request_latency'] = np.mean(all_latencies) if all_latencies else 0

    stats.pop('prevented_by_blacklist', None)
    stats.pop('flooding_prevented', None)
    stats.pop('spoofing_prevented', None)
    stats.pop('false_negatives_passed', None)
    stats.pop('ads_blacklisted_users', None)
    stats.pop('flood_attacks_executed', None) 
    stats.pop('flooding_detected', None)
    stats.pop('spoof_detected', None)
    stats.pop('false_positives', None)

    return pd.DataFrame(event_log, columns=['Time', 'Device', 'Event', 'EnergyBefore', 'EnergyAfter', 'EnergyUsed', 'SensorType', 'RequestID', 'ThroughputBytes', 'SecurityLevel']), stats


def run_secure_simulation_optimized(env, df_devices, legitimate_user_set, malicious_user_set, energy_threshold, harvest_rate, attack_config, attack_ratio, request_interval):
    """Runs a simulation in Secure mode with optimized parameters."""
    event_log = []
    stats = defaultdict(int)
    request_latencies = {} 
    middleware = None

    class SecureDeviceOptimized(BaseDevice):
        def process_request_process(self, req):
            request_id = req['RequestID']
            self.request_arrival_times[request_id] = self.env.now

            is_malicious = req['UserID'] in malicious_user_set
            sensor_type = req['SensorType']

            tx_cost = THROUGHPUT_TX_COST_MAP.get(req.get('ThroughputBytes', 10), 5) 
            rx_cost = THROUGHPUT_RX_COST_MAP.get(req.get('ThroughputBytes', 10), 3) 
            crypto_cost = SECURITY_COST_MAP.get(req.get('SecurityLevel', 'Medium'), 4) 
            base_cost = tx_cost + rx_cost + crypto_cost

            jamming_cost = attack_config['jamming']['extra_retries'] if self.jammed else 0
            if self.jammed and not is_malicious:
                stats['jamming_influence_on_legit'] += 1

            stealth_cost = attack_config['stealth']['extra_cost'] if is_malicious else 0

            total_cost = base_cost + jamming_cost + stealth_cost

            is_anomaly = False
            if total_cost > OPTIMIZED_ANOMALY_ENERGY_THRESHOLD:
                is_anomaly = True
            elif total_cost > MAX_LEGIT_COST * ANOMALY_COST_FACTOR:
                 is_anomaly = True

            if is_anomaly:
                middleware.report_suspicious_behavior(req['UserID'])

                attack_type = "UNKNOWN_ANOMALY"
                current_time = env.now
                if is_malicious:
                    if 'jamming' in attack_config and attack_config['jamming']['start'] <= current_time < attack_config['jamming']['start'] + attack_config['jamming']['duration']:
                        attack_type = "ANOMALY_DUE_TO_JAMMING"
                    elif 'spoofing' in attack_config and attack_config['spoofing']['start'] <= current_time < attack_config['spoofing']['start'] + attack_config['spoofing']['duration']:
                         attack_type = "ANOMALY_DUE_TO_SPOOFING"
                    elif 'flooding' in attack_config and attack_config['flooding']['start'] <= current_time < attack_config['flooding']['start'] + attack_config['flooding']['duration']:
                         attack_type = "ANOMALY_DUE_TO_FLOODING"
                    elif 'stealth' in attack_config and attack_config['stealth']['start'] <= current_time < attack_config['stealth']['start'] + attack_config['stealth']['duration']:
                         attack_type = "ANOMALY_DUE_TO_STEALTH"

                status = attack_type 

            else:
                status = "OK"

            if is_malicious and not status.startswith("ANOMALY_DUE_TO") and not status.startswith("PREVENTED_"): 
                 status = "FALSE_NEGATIVE_STEALTH" 
                 stats['false_negatives_passed'] += 1 

            energy_before = self.energy
            if self.energy >= energy_threshold + total_cost:
                self.energy -= total_cost
                self.total_energy_used += total_cost
                event_log.append((env.now, self.device_id, status, energy_before, self.energy, total_cost, sensor_type, request_id, req.get('ThroughputBytes'), req.get('SecurityLevel')))
                if not is_malicious and status == 'OK': 
                    stats['legit_requests_fulfilled'] += 1
                self.request_completion_times[request_id] = self.env.now
            else:
                event_log.append((env.now, self.device_id, 'DENIED', energy_before, self.energy, 0, sensor_type, request_id, req.get('ThroughputBytes'), req.get('SecurityLevel')))
                self.energy_depleted_count += 1 
                if not is_malicious:
                    stats['legit_denials'] += 1 

            yield self.env.timeout(1)
            if request_id in self.request_completion_times: 
                 self.resource_busy_time += (self.request_completion_times[request_id] - self.request_arrival_times[request_id])


    class SecureMiddlewareOptimized:
        def __init__(self, env, devices, legit_users, malicious_users, attack_ratio, request_interval):
            self.env = env
            self.devices = devices
            self.device_map = defaultdict(list)
            for dev in devices:
                self.device_map[dev.sensor_type].append(dev)

            self.system_threat_level = 'LOW'
            self.suspicious_user_strikes = defaultdict(int)
            self.blacklisted_users = set()
            self.STRIKE_LIMIT = OPTIMIZED_STRIKE_LIMIT
            self.request_interval = request_interval
            self.malicious_users = malicious_users
            self.request_counter = 0 

            self.flooding_prevented_count = 0
            self.spoofing_prevented_count = 0
            self.false_positives_count = 0 

            self.env.process(self.request_generator(legit_users, is_malicious=False, attack_ratio=attack_ratio))
            if malicious_users:
                self.env.process(self.request_generator(malicious_users, is_malicious=True, attack_ratio=attack_ratio))
                self.env.process(self.jammer())

        def report_suspicious_behavior(self, user_id):
            if user_id not in self.blacklisted_users:
                self.suspicious_user_strikes[user_id] += 1
                if self.suspicious_user_strikes[user_id] >= self.STRIKE_LIMIT:
                    self.blacklisted_users.add(user_id)
                    stats['ads_blacklisted_users'] += 1

        def enter_high_threat_mode(self):
            if self.system_threat_level == 'LOW':
                self.system_threat_level = 'HIGH'
                self.env.process(self.cooldown_process())

        def cooldown_process(self, duration=200):
            yield self.env.timeout(duration)
            self.system_threat_level = 'LOW'

        def request_generator(self, user_set, is_malicious, attack_ratio):
            num_reqs = NUM_REQUESTS * (1 - attack_ratio) if not is_malicious else NUM_REQUESTS * attack_ratio
            num_reqs = int(num_reqs)

            for i in range(num_reqs):
                yield self.env.timeout(random.uniform(*self.request_interval))
                self.request_counter += 1
                request_id = f"req_{self.request_counter}"
                user_id = random.choice(list(user_set))
                sensor_type = random.choice(['Temp', 'Humidity', 'Light', 'Voltage'])
                throughput = random.choice(POSSIBLE_THROUGHPUTS)
                security_level = random.choice(POSSIBLE_SECURITY_LEVELS)
                req = {'RequestID': request_id, 'UserID': user_id, 'SensorType': sensor_type, 'ThroughputBytes': throughput, 'SecurityLevel': security_level}

                if is_malicious:
                     stats['attack_requests_received'] += 1
                else:
                     stats['legit_requests_received'] += 1

                self.env.process(self.handle_request(req))


        def handle_request(self, req):
            is_malicious = req['UserID'] in self.malicious_users

            if req['UserID'] in self.blacklisted_users:
                stats['prevented_by_blacklist'] += 1
                if not is_malicious:
                    self.false_positives_count += 1 
                    stats['false_positives'] += 1
                event_log.append((self.env.now, -1, 'PREVENTED_BLACKLIST', np.nan, np.nan, 0, req['SensorType'], req.get('RequestID'), req.get('ThroughputBytes'), req.get('SecurityLevel')))
                return 

            is_flooding = is_malicious and (attack_config['flooding']['start'] <= self.env.now < attack_config['flooding']['start'] + attack_config['flooding']['duration'])
            if is_flooding:
                 stats['flooding_detected'] += 1
                 self.flooding_prevented_count += 1 
                 self.enter_high_threat_mode() 
                 event_log.append((self.env.now, -1, 'PREVENTED_FLOOD', np.nan, np.nan, 0, req['SensorType'], req.get('RequestID'), req.get('ThroughputBytes'), req.get('SecurityLevel')))
                 return 

            is_spoofing = is_malicious and (attack_config['spoofing']['start'] <= self.env.now < attack_config['spoofing']['start'] + attack_config['spoofing']['duration'])
            if is_spoofing:
                 stats['spoof_detected'] += 1
                 self.spoofing_prevented_count += 1 
                 event_log.append((self.env.now, -1, 'PREVENTED_SPOOF', np.nan, np.nan, 0, req['SensorType'], req.get('RequestID'), req.get('ThroughputBytes'), req.get('SecurityLevel')))
                 return 

            matching_devices = self.device_map.get(req['SensorType'])
            if matching_devices:
                dev = random.choice(matching_devices)
                with dev.resource.request() as device_req:
                    yield device_req 
                    self.env.process(dev.process_request_process(req)) 


        def jammer(self):
            yield env.timeout(attack_config['jamming']['start'])
            for d in self.devices:
                d.jammed = True
            yield env.timeout(attack_config['jamming']['duration'])
            for d in self.devices:
                d.jammed = False


    devices = [SecureDeviceOptimized(env, row, harvest_rate) for _, row in df_devices.iterrows()]
    middleware = SecureMiddlewareOptimized(env, devices, legitimate_user_set, malicious_user_set, attack_ratio, request_interval)
    env.run(until=SIMULATION_DURATION)

    stats['total_energy_harvested'] = sum(d.total_energy_harvested for d in devices)
    stats['total_energy_used'] = sum(d.total_energy_used for d in devices)
    stats['total_energy_depleted_count'] = sum(d.energy_depleted_count for d in devices)
    stats['total_resource_busy_time'] = sum(d.resource_busy_time for d in devices)

    all_latencies = []
    for dev in devices:
        for req_id in dev.request_completion_times:
            if req_id in dev.request_arrival_times:
                all_latencies.append(dev.request_completion_times[req_id] - dev.request_arrival_times[req_id])
    stats['average_request_latency'] = np.mean(all_latencies) if all_latencies else 0

    stats['flooding_prevented'] = middleware.flooding_prevented_count
    stats['spoofing_prevented'] = middleware.spoofing_prevented_count
    stats['false_positives'] = middleware.false_positives_count


    return pd.DataFrame(event_log, columns=['Time', 'Device', 'Event', 'EnergyBefore', 'EnergyAfter', 'EnergyUsed', 'SensorType', 'RequestID', 'ThroughputBytes', 'SecurityLevel']), stats

# ========== AGGREGATE ANALYSIS (NO PLOTS) ==========
def analyze_and_print_batch_results(summary_df):
    """Analyzes and prints aggregated simulation results (text only)."""
    # Calculate fulfillment and denial rates
    summary_df['fulfillment_rate'] = summary_df['legit_requests_fulfilled'] / summary_df['legit_requests_received'].replace(0, 1)
    summary_df['denial_rate'] = summary_df['legit_denials'] / summary_df['legit_requests_received'].replace(0, 1)

    # Group by mode to get average statistics
    summary_grouped = summary_df.groupby('Mode').mean(numeric_only=True)

    print("\n" + "="*70)
    print(" " * 20 + "AGGREGATE BATCH-RUN ANALYSIS")
    print("="*70)
    print(dedent("This report shows the average performance across all simulated scenarios."))

    # Print summary for each mode
    for mode in summary_df['Mode'].unique():
        if mode in summary_grouped.index:
            stats = summary_grouped.loc[mode]
            report = f"""
            ========================= SUMMARY: {mode.upper()} MODE =========================
            - Avg. Total Legitimate Requests Sent:       {stats.get('legit_requests_received', 0):.0f}
            - Avg. Total Legitimate Requests Completed: {stats.get('legit_requests_fulfilled', 0):.0f}
            - Avg. Total Legitimate Requests Denied:    {stats.get('legit_denials', 0):.0f}
            - Avg. Legitimate Request Fulfillment Rate: {stats.get('fulfillment_rate', 0):.2%}
            - Avg. Legitimate Request Denial Rate:      {stats.get('denial_rate', 0):.2%}
            - Avg. Total Attack Requests Sent:          {stats.get('attack_requests_received', 0):.0f}
            - Avg. Illegitimate Requests Serviced:      {stats.get('illegit_requests_serviced', 0):.0f} (Vulnerability Metric)
            - Avg. False Positives (Legit Blocked):     {stats.get('false_positives', 0):.0f}
            - Avg. False Negatives (Attacks Missed):    {stats.get('false_negatives_passed', 0):.0f}
            - Avg. Users Blacklisted by ADS:            {stats.get('ads_blacklisted_users', 0):.0f}
            - Avg. Flooding Attacks Prevented:          {stats.get('flooding_prevented', 0):.0f}
            - Avg. Spoofing Attacks Prevented:          {stats.get('spoofing_prevented', 0):.0f}
            - Avg. Jamming Attacks Processed:           {stats.get('jamming_attacks_processed', 0):.0f}
            - Avg. Stealth Attacks Processed:           {stats.get('stealth_attacks_processed', 0):.0f}
            - Avg. Spoofing Attacks Processed:           {stats.get('spoofing_attacks_processed', 0):.0f}
            - Avg. Total Energy Harvested:              {stats.get('total_energy_harvested', 0):.2f} mJ
            - Avg. Total Energy Used:                    {stats.get('total_energy_used', 0):.2f} mJ
            - Avg. Energy Depletion Count (Devices):    {stats.get('total_energy_depleted_count', 0):.0f}
            - Avg. Total Resource Busy Time (Devices):  {stats.get('total_resource_busy_time', 0):.2f} sim units
            - Avg. Request Latency (Processed):         {stats.get('average_request_latency', 0):.2f} sim units

            """
            print(dedent(report))

# Execute the main simulation block
if __name__ == "__main__":
    all_results = []
    print("="*70)
    print(" " * 20 + "STARTING BATCH SIMULATION RUNS (Control vs. Optimized Secure)")
    print("="*70)

    device_count_list = [5, 10, 20, 35, 50]
    user_count_list = [10, 20, 30, 40, 50]
    attack_ratio_list = [0.1, 0.2, 0.3, 0.4, 0.5]
    energy_threshold_list = [10, 20, 30, 40]

    print("Running with the following parameters:")
    print(f"  - User Counts:    {user_count_list}")
    print(f"  - Device Counts:  {device_count_list}")
    print(f"  - Attack Ratios:  {[0.0] + attack_ratio_list}") 
    print(f"  - Energy Thresholds: {energy_threshold_list}")
    print(f"  - Request Interval: {REQUEST_INTERVAL}")
    print(f"  - Harvest Rate:   {HARVEST_RATE}")
    print(f"  - Optimized Secure Mode ANOMALY_ENERGY_THRESHOLD: {OPTIMIZED_ANOMALY_ENERGY_THRESHOLD:.2f}")
    print(f"  - Optimized Secure Mode STRIKE_LIMIT: {OPTIMIZED_STRIKE_LIMIT}")
    print("-" * 70)

    total_runs = len(user_count_list) * len(device_count_list) * len([0.0] + attack_ratio_list) * len(energy_threshold_list) * 2 
    run_count = 0

    for u_count in user_count_list:
        all_user_ids = list(range(1, u_count + 1))
        for d_count in device_count_list:
            df_devices = generate_device_profiles(d_count)
            for e_thresh in energy_threshold_list:
                attack_ratios_to_run = [0.0] + attack_ratio_list
                for a_ratio in attack_ratios_to_run:
                    random_attack_config = generate_random_attack_schedule(BASE_ATTACK_CONFIG, SIMULATION_DURATION)

                    num_attackers = int(u_count * a_ratio)
                    num_attackers = min(num_attackers, u_count)
                    malicious_user_set = set(random.sample(all_user_ids, num_attackers))
                    legitimate_user_set = set(all_user_ids) - malicious_user_set

                    # --- Run Control Simulation ---
                    run_count += 1
                    scenario_header_ctrl = f"[{run_count}/{total_runs}] SCENARIO (Control): U={u_count}, D={d_count}, A={a_ratio}, T={e_thresh}, H={HARVEST_RATE}"
                    print(f"\nRunning {scenario_header_ctrl}...")
                    env_ctrl = simpy.Environment()
                    events_ctrl_df, stats_ctrl = run_control_simulation(
                        env_ctrl, df_devices.copy(), legitimate_user_set, malicious_user_set,
                        e_thresh, HARVEST_RATE, random_attack_config, a_ratio, REQUEST_INTERVAL
                    )
                    export_full_event_log(events_ctrl_df, 'Control', u_count, d_count, a_ratio, e_thresh)
                    
                    control_stats_to_keep = {
                        'Mode': 'Control',
                        'UserCount': u_count,
                        'DeviceCount': d_count,
                        'AttackRatio': a_ratio,
                        'EnergyThreshold': e_thresh,
                        'HarvestRate': HARVEST_RATE,
                        'legit_requests_received': stats_ctrl.get('legit_requests_received', 0),
                        'legit_requests_fulfilled': stats_ctrl.get('legit_requests_fulfilled', 0),
                        'total_energy_harvested': stats_ctrl.get('total_energy_harvested', 0),
                        'total_energy_used': stats_ctrl.get('total_energy_used', 0),
                        'illegit_requests_serviced': stats_ctrl.get('illegit_requests_serviced', 0),
                        'legit_denials': stats_ctrl.get('legit_denials', 0),
                        'attack_requests_received': stats_ctrl.get('attack_requests_received', 0),
                        'jamming_influence_on_legit': stats_ctrl.get('jamming_influence_on_legit', 0),
                        'flood_attacks_executed': stats_ctrl.get('flood_attacks_executed', 0),
                        'total_energy_depleted_count': stats_ctrl.get('total_energy_depleted_count', 0),
                        'total_resource_busy_time': stats_ctrl.get('total_resource_busy_time', 0),
                        'average_request_latency': stats_ctrl.get('average_request_latency', 0),
                        'jamming_attacks_processed': stats_ctrl.get('jamming_attacks_processed', 0),
                        'stealth_attacks_processed': stats_ctrl.get('stealth_attacks_processed', 0),
                        'spoofing_attacks_processed': stats_ctrl.get('spoofing_attacks_processed', 0)
                    }
                    all_results.append(control_stats_to_keep)


                    # --- Run Optimized Secure Simulation ---
                    run_count += 1
                    scenario_header_secure = f"[{run_count}/{total_runs}] SCENARIO (Secure_Optimized): U={u_count}, D={d_count}, A={a_ratio}, T={e_thresh}, H={HARVEST_RATE}"
                    print(f"\nRunning {scenario_header_secure}...")
                    env_secure = simpy.Environment()
                    events_secure_df, stats_secure = run_secure_simulation_optimized(
                        env_secure, df_devices.copy(), legitimate_user_set, malicious_user_set,
                        e_thresh, HARVEST_RATE, random_attack_config, a_ratio, REQUEST_INTERVAL
                    )
                    export_full_event_log(events_secure_df, 'Secure_Optimized', u_count, d_count, a_ratio, e_thresh)
                    all_results.append({'Mode': 'Secure_Optimized', 'UserCount': u_count, 'DeviceCount': d_count,
                                        'AttackRatio': a_ratio, 'EnergyThreshold': e_thresh,
                                        'HarvestRate': HARVEST_RATE, **stats_secure})


    master_summary_df_optimized = pd.DataFrame(all_results).fillna(0)
    master_summary_df_optimized.to_csv(os.path.join(output_dir, "master_simulation_summary_optimized.csv"), index=False)

    analyze_and_print_batch_results(master_summary_df_optimized)

    print(f"\nBatch simulation complete. Summary saved in '{output_dir}' directory.")

