function control(page: any, proxy: any, url: string) {
  page.goto(url);
  const p = new HttpProxy({});
  proxy.web(url);
}
