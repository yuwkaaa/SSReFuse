<?php
function control($client, $url) {
    $client->send($url);
    getUrl($url, false);
}
