# Environment Setup Guide

## Creating Your .env File

1. In the `backend` directory, create a file named `.env`

2. Copy the following content into your `.env` file:

```env
# OpenAI Configuration
OPENAI_API_KEY=your_openai_api_key_here

# Server Configuration
PORT=8000

# LLM Model Configuration (optional, defaults to gpt-4)
OPENAI_MODEL=gpt-4
```

3. Replace `your_openai_api_key_here` with your actual OpenAI API key

## Getting Your OpenAI API Key

1. Go to https://platform.openai.com/
2. Sign up or log in
3. Navigate to API Keys section
4. Create a new API key
5. Copy the key and paste it in your `.env` file

## Important Notes

- Never commit your `.env` file to version control
- The `.env` file is already in `.gitignore`
- Keep your API key secure and private

## Example .env File

```env
OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
PORT=8000
OPENAI_MODEL=gpt-4
```

