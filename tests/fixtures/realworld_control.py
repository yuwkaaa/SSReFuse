def control(session, oauth, url):
    session.get(url)
    oauth.fetch_token(token_url=url)
