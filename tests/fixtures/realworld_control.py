def control(session, oauth, client, url):
    session.get(url)
    oauth.fetch_token(token_url=url)
    client.get(url)
