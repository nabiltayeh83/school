<?php

namespace App\Http\Controllers;

use OpenApi\Attributes as OA;

#[OA\Info(
    title: 'School Management API',
    version: '1.0.0',
    description: 'API documentation for School Management System'
)]
#[OA\Server(
    url: 'http://localhost:8000/api',
    description: 'Local server'
)]
#[OA\SecurityScheme(
    securityScheme: 'bearerAuth',
    type: 'http',
    scheme: 'bearer',
    bearerFormat: 'JWT'
)]
abstract class Controller
{
}
