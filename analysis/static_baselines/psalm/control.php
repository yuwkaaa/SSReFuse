<?php
$url = $_GET['url'];
$body = file_get_contents($url);
echo $body;
