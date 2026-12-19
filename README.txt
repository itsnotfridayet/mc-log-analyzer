threat_analyzer.py: a Python Minecraft/NGINX/SSH log analysis tool
Author: Jace Deshazer
Date: 12/10/2026

Usage:
	python3 threat_analyzer.py <Minecraft log path> <NGINX log path> <SSH log path>
	Leave parameters blank to use default demo files (minecraft.log, error.log, journalctl_ssh.log)

Purpose:
	The purpose of this program is to analyze 3 log data sources (mc server log, nginx error log, ssh log) from my Minecraft server hosting system. For reference, I host a Minecraft server locally, which is then reverse proxied by an NGINX server (connected via wireguard to mc server) sitting in the cloud, which acts as the public-facing endpoint for my server. This tool helps me get a top-down view of all the IP addresses that are attempting to compromise/probe my server by showing me who, what, and where things are happening. Using these insights, I can create appropriate firewall rules to prevent further attacks/probing. 

AI use disclaimer:

	For this project, I used an instance of DeepSeek V4 Flash hosted locally on my Mac to aid in fleshing out some parts of the program. HOWEVER, the overall program design, requirements, general function design, etc., are all my own doing. I only used it as a task accelerator to help get this project done quicker, and to help fill in some gaps in knowledge that I had. I have vetted every line of AI code and made an effort to fully understand EVERYTHING it gave me. Therefore, all comments in this program are my own. The contents of this file are also written entirely by me.

Function descriptions:
	
	----- IP Parsing -----
	valid_ip(token): Accepts an ip address as 'token', returns a string representation of the IP if it is valid, else, reutrns a None datatype
	parse_minecraft_ips(path): Accepts a path to a Minecraft log file. Returns a list of parsed IP addresses. IP addresses are checked for validity with valid_ip
	parse_nginx_ips(path): Accepts a path to a NGINX log file. Returns a list of parsed IP addresses. IP addresses are checked for validity using valid_ip.
	parse_ssh_ips(path): Accepts a path to a journalctl ssh log file. Returns a list of parsed IP addresses. IP addresses are checked for validity using valid_ip.
	build_index(source_map): Accepts a dict of log file names paired to their respective ip lists (source_map). returns a tuple containing: 
		counters - a dictionary containing log name paired with a Counter object that counts IP occurrences in that source.
		all_ips - a Counter object that counts the occurrences of an ip address across all sources.
		owners - a dictionary containing ip addresses paired to a set containing all logs where that ip address appeared
	top_hits(counter, limit=10): Accepts a Counter object (counter) and a limit parameter with a default value of 10. Returns the top 'limit' most common ip addresses in the Counter
	correlated_ips(owners, min_sources=2): Accepts an dictionary containing ip addresses paired to a set containing all log where that ip address appeared (owners) and a min_sources value with a default of 2. Returns a list of ips that appear in the min_sources specified # of logs. 
	
	----- Geolocation -----
	geolocate(ip): Accepts an IP address (ip), and retrieves it's geolocation data using the free ip-api.com geolocation api. Returns a dictionary containing all relevant information about the ip address, or a dictionary with the "status" field set to "error". Uses the urllib.request module to make an API request. The request returns a JSON string which is parsed by the function.
	
	----- Display functions -----
	fmt_geo(info): Accepts a dictionary containing geolocation info (info). Returns a more human-readable string containing the relevant geolocation data.
	show_top(counters, source, limit): Accepts a dictionary containing log name, ip counter pairs (counters), a source string (can be Minecraft, NGINX, ssh, or all), and a limit value. Returns a human-readable string containing the top 'limit' hits from ip addresses in the given 'source'.
	show_correlations(owners): Accepts a dictionary containing ip address, set containing matching log names pairs. Returns a human-readable string showing the correlations.
	show_geo(ips, limit): Accepts a list of ip addresses and a limit value. Shows the geolocation info for each ip in the set, up to 'limit', IPs. Uses the fmt_geo and geolocation function.
	
	----- Menu -----
	menu(counters, all_ips, owners, source_map) Accepts:
		counters: A dictionary containing source name, Counter counting ip occurrences, pairs.
		all_ips: A Counter object that counts the occurrences of an ip address across all sources.
		owners: a dictionary containing ip address, set(source names where ip address appears), pairs.
		source_map: A dictionary containing log name, result of log parsing function, pairs.
	
		Prints an interactive menu loop to the terminal where the user interacts with the program.

	----- Main ----
	main(argv) Accepts command line arguments (argv). Controls main program flow and prints a default summary before displaying the options menu.

What was learned?
	
	Throughout this project, I strengthened my skills in a few key areas:
		Agentic development: I used my own locally-hosted DeepSeek V4 Flash agent instance using Antirez's DwarfStar4 inference engine (available at https://github.com/antirez/ds4). This was an awesome opportunity to experiment with using real-world agent tools and experiment with bleeding-edge inference engines.

		Python modules: During the development of this project, I came across multiple modules that I previously had no experience with. Specifically, the ones that intrigued me the most were 'ipaddress' for ip parsing, 'collections.Counter' for data analysis, and 'urllib.request' for gathering data from the internet via http requests. The use of these modules greatly sped up development by saving me from the need to write this functionality myself. I will surely use these in future projects.

How is Python applicable to cyber?

	Python is incredibly useful to cybersecurity, mainly due to the numerous ways you can use it. Its data analysis features make things like log analysis, data science, machine learning, etc., incredibly approachable and easy to read. Python can also be used almost like a native scripting language, which can allow you to control or gather information from your local system with relative ease, making cybersecurity/IT tasks such as provisioning, log gathering/analysis, configuration, etc., not too difficult. Finally, it is multi-platform, so any cyber/it tool you design for one system can easily be brought over to any other system with little to no modification whatsoever, which can be useful for large environments where many operating systems and system architectures may be used.

	
