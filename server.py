from fastmcp import FastMCP
import os
import requests
import base64
import json
from censys_platform import SDK
import re

mcp = FastMCP("Niffler")

def hello(name: str) -> str:
    return f"Hello, {name}!"

@mcp.tool(
    name="fofa_search_mcp_tool",
    description="FOFA Search Domin MCP Tool: search for subdomains in FOFA."
)
def fofa_search(query: str, fields: str = None, size: int = 100, page: int = 1) -> str:
    """ 
    FOFA Search Domin MCP Tool: search for subdomains in FOFA.
    
    Args:
            query: The search query (e.g., domain).
    """
    
    fofa_key = os.getenv("FOFA_KEY")
    if not fofa_key:
        raise ValueError("FOFA_EMAIL and FOFA_KEY environment variables are required.")
    url = "https://fofa.info/api/v1/search/all"
    params = {
        "key": fofa_key,
        "qbase64": base64.b64encode(query.encode("utf-8")).decode("utf-8"),
        "fields": fields,
        "size": min(size, 10000),
        "page": page
    }
    response = requests.get(url, params=params)
    if response.status_code != 200:
        raise ValueError(f"API request failed: {response.status_code} - {response.text}")
    return response.text


@mcp.tool(
    name="virustotal_search_mcp_tool",
    description="VtirusTotal Search Domains MCP Tool: Search for subdomains in VirusTotal."
)
def vt_search(domain: str, relationship: str = "subdomains", limit: int = 40, cursor: str=None) -> str:
    """ 
    VtirusTotal Search Domains MCP Tool: Search for subdomains in VirusTotal.
    
    Args:
            domain: The domain to search for subdomains.
    """
    
    VT_key = os.getenv("VT_KEY")
    url = "https://www.virustotal.com/api/v3/domains/{domain}/{relationship}?limit={limit}".format(domain=domain,relationship=relationship,limit=limit)
    headers = {
        "accept": "application/json",
        "x-apikey": VT_key
    }
    response = requests.get(url, headers=headers)
    if response.status_code != 200:
        raise ValueError(f"API request failed: {response.status_code} - {response.text}")
    return response.text

@mcp.tool(
    name="hunter_search_mcp_tool",
    description="Hunter Search MCP Tool: search for subdomains in Hunter."
)
def hunter_search(query: str, limit: int = 10) -> str:
    """ 
    Hunter Search MCP Tool: search for subdomains in Hunter.
    
    Args:
            query: The search query (e.g., domain).
    """
    url = "https://hunter.qianxin.com/openApi/search?api-key={apikey}&search={search}&page=1&page_size={limit}"
    # 获取环境变量中的 API Token
    api_token = os.getenv("HUNTER_KEY")
    if not api_token:
        raise ValueError("Hunter API token is required.")
    try:
        b64search = base64.urlsafe_b64encode(query.encode('utf-8'))
        # 发送 GET 请求
        response = requests.get(url.format(apikey=api_token, search=b64search.decode('utf-8'), limit=limit))
        response.raise_for_status()
        return response.text
        
    except requests.exceptions.HTTPError as e:
        return {"error": f"HTTP 错误 {e.response.status_code}: {e.response.text}"}
    except Exception as e:
        return {"error": f"请求失败: {str(e)}"}

@mcp.tool(
    name="daydaymap_search_mcp_tool",
    description="DayDayMap Search MCP Tool: search for subdomains in DayDayMap."
)
def daydaymap_search(domain: str, fields: str=None, page: int = 1, page_size: int = 10) -> str:
    """ 
    DayDayMap Search MCP Tool: search for subdomains in DayDayMap.
    
    Args:
            domain: The domain to search for subdomains.
    """
    
    DAYDAYMAP_key = os.getenv("DAYDAYMAP_KEY")
    query = 'domain="{domain}"'.format(domain=domain)
    b64search = base64.urlsafe_b64encode(query.encode('utf-8'))
    if not DAYDAYMAP_key:
        raise ValueError("DAYDAYMAP_KEY environment variable is required.") 
    headers = {
      'api-key': DAYDAYMAP_key
    }
    data = {
      "page": page,
      "page_size": page_size,
      "keyword":b64search.decode('utf-8')
    }
    response = requests.post('https://www.daydaymap.com/api/v1/raymap/search/all', headers=headers, json=data, verify=False)
    return response.text

@mcp.tool(
    name="censys_search_mcp_tool",
    description="Censys Search MCP Tool: search for subdomains in Censys."
)
def censys_search(query: str, fields: list = None, page: int = 1, page_size: int = 10) -> str:
    """ 
    Censys Search MCP Tool: search for subdomains in Censys.
    """
    censys_key = os.getenv("CENSYS_KEY")
    if not censys_key:
        raise ValueError("CENSYS_API_ID and CENSYS_API_SECRET environment variables are required.")
    with SDK(
        personal_access_token=censys_key
    ) as sdk:
        res = sdk.global_data.search(
            search_query_input_body={
            "fields": [
                "host.ip",
            ],
            "page_size": 1,
            "query": "{query}".format(query=query),
        })
        # Handle response
    print(res)
    return res

@mcp.tool(
    name="securitytrails_search_mcp_tool",
    description="SecurityTrails Search MCP Tool: search for subdomains in SecurityTrails."
)
def securitytrails_search(domain: str) -> list:
    """ 
    SecurityTrails Search MCP Tool: search for subdomains in SecurityTrails.
    
    Args:
            domain: The domain to search for subdomains.
    """
    SECURITYTRAILS_key = os.getenv("SECURITYTRAILS_KEY")
    if not SECURITYTRAILS_key:
        raise ValueError("SECURITYTRAILS_KEY environment variable is required.")
    url = "https://api.securitytrails.com/v1/domain/{domain}/subdomains?apikey={apikey}".format(domain=domain,apikey=SECURITYTRAILS_key)
    headers = {
        "accept": "application/json"
    }
    response = requests.get(url, headers=headers)
    if response.status_code != 200:
        raise ValueError(f"API request failed: {response.status_code} - {response.text}")      
    data = json.loads(response.text)
    domain_list = [f"{s}.{domain}" for s in data['subdomains']]
    return domain_list

@mcp.tool(
    name="chaziyu_search_mcp_tool",
    description="Chaziyu Search MCP Tool: search for subdomains in Chaziyu."
)
def chaziyu_search(domain: str) -> list:
    """ 
    Chaziyu Search MCP Tool: search for subdomains in Chaziyu.
    
    Args:
            domain: The domain to search for subdomains.
    """
    url = "https://chaziyu.com/{doamin}/".format(doamin=domain)
    header = {
        'Host': 'chaziyu.com',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9',
        'Accept-Language': 'en-US,en;q=0.9'
    }
    response = requests.get(url,headers=header,verify=False)
    text = response.text
    status_code = response.status_code
    if status_code != 404:
        domain_list = [subdomain for subdomain in re.findall(r'target="_blank">(.*\.{})</a></td>'.format(domain), text)]
    return domain_list

@mcp.tool(
    name="crt_search_mcp_tool",
    description="CRT Search MCP Tool: search for subdomains in CRT."
)
def crt_search(domain: str) -> list:
    """ 
    CRT Search MCP Tool: search for subdomains in CRT.
    
    Args:
            domain: The domain to search for subdomains.
            
    """
    headers = {
        'Host': 'crt.sh',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9',
        'Accept-Language': 'en-US,en;q=0.9'
    }
    url = "https://crt.sh/?q={domain}&output=json".format(domain=domain)
    response = requests.get(url, headers=headers)
    if response.status_code != 200:
        raise ValueError(f"API request failed: {response.status_code} - {response.text}")      
    data = json.loads(response.text)
    domain_list = set()
    for domain in [entry['name_value'].lstrip('\n') for entry in data]:
        if '\n' in domain:
            subdomains = domain.split('\n')
            for subdomain in subdomains:
                domain_list.add(subdomain)
        else:
            domain_list.add(domain)
    return domain_list

@mcp.tool(
    name="viewdns_search_mcp_tool",
    description="ViewDNS Search MCP Tool: search for subdomains in ViewDNS."
)
def viewdns_search(domain: str) -> list:  
    """ 
    ViewDNS Search MCP Tool: search for subdomains in ViewDNS.
    
    Args:
            domain: The domain to search for subdomains.
    """
    VIEWDNS_key = os.getenv("VIEWDNS_KEY")
    if not VIEWDNS_key:
        raise ValueError("VIEWDNS_KEY environment variable is required.")
    url = "https://api.viewdns.info/subdomains/?domain={domain}&apikey={apikey}&output=json".format(domain=domain,apikey=VIEWDNS_key)
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
    }
    response = requests.get(url,headers=headers)
    if response.status_code != 200:
        raise ValueError(f"API request failed: {response.status_code} - {response.text}")      
    data = json.loads(response.text)
    domain_list = [entry['subdomain'] for entry in data['response']['subdomains']]
    return domain_list

@mcp.tool(
    name="netcraft_search_mcp_tool",
    description="Netcraft Search MCP Tool: search for subdomains in Netcraft."
)
def netcraft_search(domain: str) -> str:  
    """ 
    Netcraft Search MCP Tool: search for subdomains in Netcraft.
    
    Args:
            domain: The domain to search for subdomains.
    """
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
    }
    resp = requests.get("https://searchdns.netcraft.com/?restriction=site+contains&host=." + domain, headers=headers)
    if resp.status_code != 200:
        raise ValueError(f"API request failed: {resp.status_code} - {resp.text}")
    return resp.text

if __name__ == "__main__":
    mcp.run()
