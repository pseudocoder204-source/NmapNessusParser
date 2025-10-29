from flask import Flask, render_template, request, redirect, url_for
from tenable.io import TenableIO
from time import sleep
import subprocess
import re

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def home():    
    if request.method == 'GET':
        return render_template('index.html')

    if request.method == 'POST':
        if request.form.get("nmap_btn") == '1':
            return redirect(url_for('nmap'))
        elif request.form.get("nikto_btn") == "1":
            return redirect(url_for('nikto'))
        else:
            return redirect(url_for('home'))
        
@app.route('/nmap', methods=['GET', 'POST'])
def nmap():
    def nmap_ping_scan():
        nmap_output = subprocess.run(['sudo','nmap', '-sn', '192.168.1.0/24'], capture_output=True)
        nmap_output = nmap_output.stdout.decode('utf-8')
        return nmap_output
    
    def find_ip_addrs(nmap_output):
        ip_regex = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        ip_addrs = re.findall(ip_regex,nmap_output)
        return ip_addrs
    
    def find_device_names(nmap_output):
        device_name_regex = r"report for\s+(.*?)(?:\s+\(|\s*Host is up)"
        ip_regex = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        device_names = re.findall(device_name_regex, nmap_output)
        for i,device in enumerate(device_names):
            if re.fullmatch(ip_regex, device):
                device_names[i] = "NOT FOUND"
        return device_names
    
    def compile_lists(list1, list2, list3, list4):
        compiled_list = []
        for i in range(0, len(list1)):
            compiled_list.append([list1[i], list2[i], list3[i], list4[i]])
        return compiled_list

    def find_latency(nmap_output):
        latency_regex = r"\d+\.\d+s"
        latency_time = re.findall(latency_regex, nmap_output)
        latency_time.append("N/A")
        return latency_time

    def find_mac(nmap_output):
        mac_regex = r"\w\w\:\w\w\:\w\w\:\w\w\:\w\w"
        mac_addrs = re.findall(mac_regex, nmap_output)
        mac_addrs.append("NOT FOUND")
        return mac_addrs

    #raw_nmap_output
    ping_scan_output = nmap_ping_scan()

    #Different attribute lists
    ip_address_list = find_ip_addrs(ping_scan_output)
    device_names_list = find_device_names(ping_scan_output)
    mac_address_list = find_mac(ping_scan_output)
    latency_time_list = find_latency(ping_scan_output)

    #complies it to a 2D list
    nmap_output_list = compile_lists(ip_address_list, device_names_list, mac_address_list, latency_time_list)

    return render_template('nmap.html', nmap_output=nmap_output_list)

@app.route('/scanports/<ip_address>', methods=['GET', 'POST'])
def scanports(ip_address):
    if request.method == 'POST':
        if request.form.get('sub_btn') == '1':
            stealth_level = request.form.get('stealth')
            return redirect(url_for('open_ports', stealth_level=stealth_level, ip_address=ip_address))  
    return render_template('scanports.html')

@app.route('/open_ports', methods = ['GET', 'POST'])
def open_ports():
    def scan_ports(stealth, ip_addr):
        nmap_output = subprocess.run(['nmap', f'-{stealth}', ip_addr], capture_output=True)
        nmap_output = nmap_output.stdout.decode('utf-8')
        ports_regex = r"\d+\/\w+ +\w+ +\w+-?\w+"
        ports = re.findall(ports_regex, nmap_output)
        for i in range(0,len(ports)):
            ports[i] = ports[i].split(' ') #splits the string into a lsit
            ports[i] = [item for item in ports[i] if item]
            for x in ports[i]:
                if '/' in x:
                    string = x #"80/TCP"
                    string = string.split('/')#becomes: ['80','TCP']
                    ports[i].remove(x)# removes '80/TCP' from original list
                    ports[i].insert(0, string[0])# inserts '80' at index 0
                    ports[i].insert(1, string[1])# inserts 'tcp' at index 1
        return ports
    ip_address = request.args.get('ip_address', 'N/A')
    stealth_level = request.args.get('stealth_level', 'N/A')
    result = scan_ports(stealth_level, ip_address)
    return render_template('open_ports.html', ports=result, ip_address=ip_address)

@app.route('/<ip_address>/form/<port>', methods = ['GET', 'POST'])
def form(port, ip_address):
    if request.method=="POST":
        if request.form.get('sub_btn') == '1':
            timing = request.form.get('timing')
            nse_arg = request.form.get('nse_arg')
            return redirect(url_for('port_vulnerability', port=port, timing=timing, nse_arg=nse_arg, ip_address=ip_address))
    return render_template('form.html', port=port)

@app.route('/port_vulnerability', methods=['POST', 'GET'])
def port_vulnerability():
    port = request.args.get('port', 'N/A')
    timing = request.args.get('timing', 'N/A')
    nse_arg = request.args.get('nse_arg', 'N/A')
    ip_address = request.args.get('ip_address', 'N/A')
    output = subprocess.run(['nmap',f'-{timing}',f'-sT', '-sV', '-p', port ,'--script', nse_arg, ip_address], capture_output=True)
    output = output.stdout.decode("utf-8")
    return render_template('vuln_desc.html', desc=output)

if __name__ == '__main__':
    app.run(debug=True)