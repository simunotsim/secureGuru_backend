# Environment Variables Configuration

Create a `.env` file in the `backend` folder with the following variables:

## Required Variables

### `OPENAI_API_KEY`
- **Description**: Your OpenAI API key for LLM-based phishing detection and analysis
- **Required**: Yes
- **How to get**: 
  1. Go to https://platform.openai.com/api-keys
  2. Sign in or create an account
  3. Click "Create new secret key"
  4. Copy the key and paste it here
- **Example**: `OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`

## Optional Variables

### `OPENAI_MODEL`
- **Description**: The OpenAI model to use for LLM analysis
- **Required**: No (defaults to `gpt-3.5-turbo`)
- **Options**: 
  - `gpt-3.5-turbo` (recommended, cost-effective)
  - `gpt-4` (more accurate, more expensive)
  - `gpt-4-turbo` (better performance)
  - `gpt-4o` (latest model)
  - `gpt-4o-mini` (faster, cheaper)
- **Example**: `OPENAI_MODEL=gpt-3.5-turbo`

### `NEWSAPI_KEY`
- **Description**: Your NewsAPI.org API key for fetching cybersecurity news
- **Required**: No (news module will use fallback news if not provided)
- **How to get**:
  1. Go to https://newsapi.org/register
  2. Sign up for a free account
  3. Copy your API key from the dashboard
- **Note**: Free tier allows 100 requests per day
- **Example**: `NEWSAPI_KEY=your_newsapi_key_here`

### `PORT`
- **Description**: Port number for the FastAPI server
- **Required**: No (defaults to `8000`)
- **Example**: `PORT=8000`

## Example `.env` File

```env
# Required
OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# Optional
OPENAI_MODEL=gpt-3.5-turbo
NEWSAPI_KEY=your_newsapi_key_here
PORT=8000
```

## Setup Instructions

1. Create a file named `.env` in the `backend` folder
2. Copy the example above and fill in your actual API keys
3. Save the file
4. The application will automatically load these variables when it starts

## Security Notes

- **Never commit your `.env` file to version control** (it's already in `.gitignore`)
- Keep your API keys secret and secure
- If you share your code, use `.env.example` as a template without real keys
- Rotate your API keys if they are ever exposed
