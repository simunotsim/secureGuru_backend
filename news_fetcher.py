"""
News & Awareness Module
Uses NewsAPI.org for cyber security news
Keeps users proactive, not reactive
"""
from typing import List, Dict, Optional
from datetime import datetime, timedelta
import json
import os
import requests

# Load environment variables
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # dotenv is optional

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

class NewsFetcher:
    def __init__(self):
        # Initialize OpenAI client for summarization (optional)
        self.openai_client = None
        try:
            if OpenAI:
                api_key = os.getenv("OPENAI_API_KEY")
                if api_key:
                    self.openai_client = OpenAI(api_key=api_key)
        except:
            pass  # LLM summarization is optional
        
        # NewsAPI configuration
        self.newsapi_key = os.getenv("NEWSAPI_KEY", "")
        self.newsapi_base_url = "https://newsapi.org/v2"
        
        # Default fallback news items (if API fails)
        self.default_news = [
            {
                "title": "New 'Electricity Bill' SMS Scam Alert",
                "description": "Fraudsters are sending SMS about power cuts. Don't click links ending in .apk or .xyz. Always verify with your electricity provider directly.",
                "source": "secureGuru AI",
                "type": "alerts",
                "published": datetime.now().isoformat(),
                "published_timestamp": datetime.now().timestamp(),
                "link": "#"
            },
            {
                "title": "Fake WhatsApp Support Calls Warning",
                "description": "WhatsApp never calls for code verification. Enable 2-Factor Authentication for extra security. Never share your verification code with anyone.",
                "source": "secureGuru AI",
                "type": "news",
                "published": (datetime.now() - timedelta(days=1)).isoformat(),
                "published_timestamp": (datetime.now() - timedelta(days=1)).timestamp(),
                "link": "#"
            },
            {
                "title": "How to Check a URL Safely?",
                "description": "Look for HTTPS and verify the domain. Avoid clicking links from unknown sources. When in doubt, type the website address manually.",
                "source": "secureGuru AI",
                "type": "news",
                "published": datetime.now().isoformat(),
                "published_timestamp": datetime.now().timestamp(),
                "link": "#"
            }
        ]
        
        # Cache file path
        self.cache_file = os.path.join(os.path.dirname(__file__), "news_cache.json")
        self.cache_duration = timedelta(hours=1)  # Cache for 1 hour
        
    def fetch_newsapi(self, query: str = "cybersecurity", limit: int = 20) -> List[Dict]:
        """Fetch news from NewsAPI.org - Focused on cybersecurity"""
        if not self.newsapi_key:
            print("Warning: NEWSAPI_KEY not set. Using default news.")
            return []
        
        try:
            # NewsAPI endpoint for everything with cybersecurity keywords
            url = f"{self.newsapi_base_url}/everything"
            
            # Simplified cybersecurity query - NewsAPI works better with simpler queries
            # Focus on main cybersecurity keywords
            cybersecurity_query = (
                "cybersecurity OR \"cyber security\" OR \"information security\" OR "
                "hacking OR malware OR phishing OR ransomware OR \"data breach\" OR "
                "\"security vulnerability\" OR \"cyber attack\" OR cybercrime OR "
                "\"cyber threat\" OR \"security breach\" OR \"network security\" OR "
                "\"zero-day\" OR exploit OR vulnerability OR \"security patch\" OR "
                "\"cyber fraud\" OR \"online scam\" OR \"identity theft\" OR "
                "\"digital security\" OR \"cyber safety\" OR \"computer security\""
            )
            
            params = {
                "q": cybersecurity_query,
                "language": "en",
                "sortBy": "publishedAt",
                "pageSize": min(limit * 2, 100),  # Get more to filter, max is 100
                "apiKey": self.newsapi_key
            }
            
            response = requests.get(url, params=params, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            
            if data.get("status") == "ok" and data.get("articles"):
                articles = data.get("articles", [])
                news_items = []
                
                for article in articles:
                    # Parse article
                    title = article.get("title", "") or ""
                    description = article.get("description", "") or ""
                    url = article.get("url", "") or ""
                    source_name = article.get("source", {}) or {}
                    if isinstance(source_name, dict):
                        source_name = source_name.get("name", "Unknown")
                    else:
                        source_name = "Unknown"
                    published = article.get("publishedAt", "") or ""
                    
                    # Clean strings
                    title = title.strip() if title else ""
                    description = description.strip() if description else ""
                    url = url.strip() if url else ""
                    
                    # Skip if missing essential data
                    if not title or not url:
                        continue
                    
                    # Parse published date
                    try:
                        pub_date = datetime.fromisoformat(published.replace('Z', '+00:00'))
                        pub_timestamp = pub_date.timestamp()
                    except:
                        pub_date = datetime.now()
                        pub_timestamp = pub_date.timestamp()
                    
                    # Clean description
                    if description:
                        import re
                        description = re.sub(r'<[^>]+>', '', description)
                        description = description.strip()[:200]
                    
                    # Filter to ensure it's actually cybersecurity-related
                    text_lower = (title + " " + description).lower()
                    
                    # Exclude non-cybersecurity topics
                    exclude_keywords = [
                        'book', 'books', 'novel', 'fiction', 'author', 'publishing',
                        'bookstore', 'book store', 'book review', 'book release',
                        'book club', 'book series', 'book author', 'book publishing',
                        'recipe', 'cooking', 'food', 'restaurant', 'movie', 'film',
                        'music', 'sports', 'game', 'gaming', 'entertainment', 'celebrity',
                        'fashion', 'travel', 'weather', 'politics', 'election', 'vote'
                    ]
                    
                    # Skip if contains excluded keywords
                    if any(exclude_kw in text_lower for exclude_kw in exclude_keywords):
                        continue
                    
                    # Comprehensive cybersecurity keywords (must have at least one)
                    cybersecurity_keywords = [
                        'cyber', 'security', 'hack', 'malware', 'phishing', 'ransomware',
                        'breach', 'vulnerability', 'exploit', 'attack', 'threat', 'scam',
                        'fraud', 'data leak', 'privacy', 'encryption', 'firewall', 'intrusion',
                        'cybercrime', 'cyber attack', 'cyber threat', 'security breach',
                        'network security', 'cyber defense', 'cyber incident', 'security alert',
                        'zero-day', 'security patch', 'cyber fraud', 'online scam',
                        'identity theft', 'cyber awareness', 'digital security', 'cyber safety',
                        'computer security', 'it security', 'security flaw', 'security risk',
                        'data breach', 'information security', 'cybersecurity threat'
                    ]
                    
                    # Skip if not clearly cybersecurity-related (must have at least one cyber keyword)
                    if not any(kw in text_lower for kw in cybersecurity_keywords):
                        continue
                    
                    # Determine type based on keywords
                    if any(kw in text_lower for kw in ['alert', 'warning', 'advisory', 'critical', 'urgent', 'breach', 'attack']):
                        news_type = "alerts"
                    else:
                        news_type = "news"
                    
                    news_item = {
                        "title": title,
                        "link": url,
                        "description": description or "Click to read the full article.",
                        "source": source_name,
                        "type": news_type,
                        "published": pub_date.isoformat(),
                        "published_timestamp": pub_timestamp
                    }
                    
                    news_items.append(news_item)
                
                return news_items
            else:
                print(f"NewsAPI error: {data.get('message', 'Unknown error')}")
                return []
                
        except requests.exceptions.RequestException as e:
            print(f"Error fetching from NewsAPI: {e}")
            return []
        except Exception as e:
            print(f"Unexpected error with NewsAPI: {e}")
            import traceback
            traceback.print_exc()
            return []
    
    def fetch_all_news(self, limit_per_feed: int = 10) -> List[Dict]:
        """Fetch news from NewsAPI"""
        try:
            # Fetch cybersecurity news
            news = self.fetch_newsapi(query="cybersecurity", limit=limit_per_feed * 3)
            
            # Sort by published date (newest first)
            news.sort(key=lambda x: x.get('published_timestamp', 0), reverse=True)
            
            return news
        except Exception as e:
            print(f"Error fetching all news: {e}")
            return []
    
    def get_cached_news(self) -> Optional[List[Dict]]:
        """Get cached news if still valid"""
        try:
            if not os.path.exists(self.cache_file):
                return None
            
            with open(self.cache_file, 'r', encoding='utf-8') as f:
                cache_data = json.load(f)
            
            # Check if cache is still valid
            cache_time = datetime.fromisoformat(cache_data.get('timestamp', ''))
            if datetime.now() - cache_time < self.cache_duration:
                return cache_data.get('news', [])
            
            return None
        except Exception as e:
            print(f"Error reading cache: {e}")
            return None
    
    def cache_news(self, news: List[Dict]):
        """Cache news items"""
        try:
            cache_data = {
                "timestamp": datetime.now().isoformat(),
                "news": news
            }
            with open(self.cache_file, 'w', encoding='utf-8') as f:
                json.dump(cache_data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            print(f"Error caching news: {e}")
    
    def get_latest_news(self, limit: int = 10, force_refresh: bool = False) -> List[Dict]:
        """Get latest news (from cache or fetch new)"""
        # Try cache first (unless force refresh)
        if not force_refresh:
            cached_news = self.get_cached_news()
            if cached_news and len(cached_news) > 0:
                # Filter cached news to ensure valid links
                valid_cached = [
                    item for item in cached_news 
                    if item.get('link') 
                    and item.get('link') != '#' 
                    and (item.get('link', '').startswith('http://') or item.get('link', '').startswith('https://'))
                ]
                if valid_cached and len(valid_cached) > 0:
                    return valid_cached[:limit]
        
        # Fetch new news from NewsAPI
        try:
            news = self.fetch_all_news(limit_per_feed=limit * 2)  # Get more to filter
            
            # Filter out items without proper links
            news = [
                item for item in news 
                if item.get('link') 
                and item.get('link') != '#' 
                and (item.get('link', '').startswith('http://') or item.get('link', '').startswith('https://'))
            ]
            
            # If we got real news, cache it
            if news and len(news) > 0:
                self.cache_news(news)
                return news[:limit]
        except Exception as e:
            print(f"Error fetching news: {e}")
            import traceback
            traceback.print_exc()
        
        # Only fallback to default news if we truly have no API news
        # Try cache one more time before giving up
        cached_news = self.get_cached_news()
        if cached_news and len(cached_news) > 0:
            valid_cached = [
                item for item in cached_news 
                if item.get('link') 
                and item.get('link') != '#' 
                and (item.get('link', '').startswith('http://') or item.get('link', '').startswith('https://'))
            ]
            if valid_cached and len(valid_cached) > 0:
                return valid_cached[:limit]
        
        # Last resort: default news (but these won't have real links)
        return self.default_news[:limit]
    
    def get_alerts(self, limit: int = 5) -> List[Dict]:
        """Get only alerts (not general news)"""
        all_news = self.get_latest_news(limit=20, force_refresh=True)
        alerts = [item for item in all_news if item.get('type') == 'alerts']
        return alerts[:limit]
    
    def get_trends(self, limit: int = 5) -> List[Dict]:
        """Get scam trends and news"""
        all_news = self.get_latest_news(limit=20, force_refresh=True)
        trends = [item for item in all_news if item.get('type') == 'news']
        return trends[:limit]
    
    def categorize_news(self, news_item: Dict) -> str:
        """Categorize news item (HIGH RISK, ADVISORY, TIP)"""
        title_lower = news_item.get('title', '').lower()
        description_lower = news_item.get('description', '').lower()
        text = title_lower + ' ' + description_lower
        
        # High risk keywords
        high_risk_keywords = ['attack', 'breach', 'vulnerability', 'exploit', 'malware', 'ransomware', 'phishing', 'scam', 'fraud', 'hack', 'leak']
        if any(keyword in text for keyword in high_risk_keywords):
            return 'HIGH RISK'
        
        # Advisory keywords
        advisory_keywords = ['update', 'patch', 'security', 'warning', 'alert', 'advisory']
        if any(keyword in text for keyword in advisory_keywords):
            return 'ADVISORY'
        
        # Default to tip
        return 'TIP OF THE DAY'
    
    def summarize_news(self, news_item: Dict, use_llm: bool = False) -> str:
        """
        Summarize news item in simple terms
        Optional: Uses LLM for better summarization
        """
        if not use_llm or not self.openai_client:
            # Simple truncation
            description = news_item.get('description', '')
            if len(description) > 150:
                return description[:150] + '...'
            return description
        
        try:
            # Use LLM to summarize in simple terms
            prompt = f"""Summarize this cybersecurity news in simple, easy-to-understand language for non-technical users. Keep it under 100 words.

Title: {news_item.get('title', '')}
Description: {news_item.get('description', '')}

Provide a clear, simple summary that explains:
- What the threat/alert is
- Why it matters
- What users should do

Use everyday language, avoid technical jargon."""

            response = self.openai_client.chat.completions.create(
                model=os.getenv("OPENAI_MODEL", "gpt-3.5-turbo"),
                messages=[
                    {"role": "system", "content": "You are a cybersecurity awareness assistant. Summarize news in simple, clear language for everyday users."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3,
                max_tokens=150
            )
            
            summary = response.choices[0].message.content.strip()
            return summary
        except Exception as e:
            print(f"Error summarizing news with LLM: {e}")
            # Fallback to simple truncation
            description = news_item.get('description', '')
            if len(description) > 150:
                return description[:150] + '...'
            return description

# Global news fetcher instance
news_fetcher = NewsFetcher()
